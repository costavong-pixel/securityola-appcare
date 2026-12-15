from __future__ import annotations

import base64
import codecs
import hashlib
import os
import stat
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest

import appcare.backups.filesystem as filesystem
from appcare.backups.contracts import BackupTarget
from appcare.backups.filesystem import _is_secret_path, _SecretContentScanner
from appcare.revision import BaselineEntry
from appcare.revision.mirror import _looks_secret
from appcare.services.security import contains_credential_like, is_secret_key

_LONG_STREAM_GAP_BYTES = filesystem._STREAM_VALIDATION_BYTES + 1

_SHARED_SECRET_NAMES = (
    b"pass",
    b"password",
    b"passphrase",
    b"secret",
    b"token",
    b"api_key",
    b"api-key",
    b"authorization",
    b"cookie",
    b"credential",
    b"private_key",
    b"private-key",
    b"access_token",
    b"access-token",
    b"refresh_token",
    b"refresh-token",
    b"session_token",
    b"session-token",
    b"service_password",
    b"service_authorization",
    b"token_count",
    b"access_token_count",
    b"cookie_name",
    b"credential_label",
    b"password_hint",
)
_PHP_ASSIGNMENT_REPROS = (
    b"<?php $password /* <? */ = 'fixture-value';",
    b"<?php $password /* <?= */ = 'fixture-value';",
    b"<?php $password // <?\n = 'fixture-value';",
    b"<?php $password # <?=\n = 'fixture-value';",
    b"<?php $cfg['password'] = 'fixture-value';",
    b'<?php $cfg["token"] = "fixture-value";',
    b"<?php $GLOBALS['DB_PASSWORD'] = 'fixture-value';",
    b"<?php $cfg['password' /* <? */ ] /* <?= */ = 'fixture-value';",
    b"<?php $cfg['service_password'] = 'fixture-value';",
    b"<?php $cfg['password']['nested'] = 'fixture-value';",
    b"<?php $GLOBALS['service_password']['nested']['leaf'] = 'fixture-value';",
    b"<?php $cfg['password'][$indexes['public']] = 'fixture-value';",
    b"<?php $cfg['password'][1/2] = 'fixture-value';",
    b"<?php $cfg['service.password'] = 'fixture-value';",
    b"<?php $cfg['password'][/* <? */ 'nested' /* ] */] = 'fixture-value';",
)
_PHP_COMPUTED_LVALUES = (
    b"$cfg['pass'.'word']",
    b"$cfg[strtolower('PASSWORD')]",
    b"$obj->{'pass'.'word'}",
    b"${'pass'.'word'}",
    b"$config[base64_decode('cGFzc3dvcmQ=')]",
    b"$cfg[$key]",
    b"$obj->{$key}",
    b"$obj->$key",
    b"${$key}",
    b"$$key",
    b'$cfg["$key"]',
    b"$cfg['public'][$key]->value",
    b"$obj->{strtolower('PASSWORD')}['nested']",
    b"$cfg[/* ] */ strtolower( /* } */ 'PASSWORD')]",
    b"$obj->getConfig()['pass'.'word']",
    b"getConfig()->{'pass'.'word'}",
    b"$factory()['pass'.'word']",
)
_PHP_COMPUTED_TAG_REPROS = (
    b"http:// <?php $cfg['pass'.'word'] = 'fixture-value'; ?>",
    b"$100 // <?php $cfg[$key] = 'fixture-value'; ?>",
    b"public /* <?php $cfg[$key] = 'fixture-value'; ?>",
    b"public # <?php $obj->{$key} = 'fixture-value'; ?>",
    b"<?php // public ?><?php $cfg[$key] = 'fixture-value'; ?>",
    b"<?php # public ?><?= $cfg[$key] = 'fixture-value'; ?>",
    b"<?php /* ?> <? */ $cfg[$key] = 'fixture-value'; ?>",
    b"<?php #[A] function f() { $cfg[$key] = 'fixture-value'; }",
    b"<?php $label = `/*`; $cfg[$key] = 'fixture-value';",
)
_PHP_COMPUTED_HEREDOC_REPROS = (
    b"<?php $body = <<<TXT\n?>\nTXT; $cfg[$key] = 'fixture-value';",
    b"<?php $body = <<<TXT\n/*\nTXT; $cfg[$key] = 'fixture-value';",
)
_PHP_COMPUTED_FOREACH_REPROS = (
    b"<?php foreach ($items as $cfg[$key]) { }",
    b"<?php foreach ($items as $cfg[$key] => $value) { }",
    b"<?php foreach ($items as [$public, $cfg[$key]]) { }",
    b"<?php foreach ($items as list($public, $cfg[$key])) { }",
)
_PHP_COMPUTED_OPAQUE_CALL_REPROS = (
    b"<?php eval(\"$cfg[$key] = 'fixture-value';\");",
    b"<?php call_user_func('define', $key, 'fixture-value');",
    b"<?php call_user_func_array('define', [$key, 'fixture-value']);",
)
_PHP_COMPUTED_DESTRUCTURE_REPROS = (
    b"<?php [$cfg['pass'.'word']] = ['fixture-value'];",
    b"<?php list($cfg[$key]) = ['fixture-value'];",
    b"<?php [[$cfg[$key]], $public] = [['fixture-value'], 'public'];",
    b"<?php list($public, list($obj->{$key})) = ['public', ['fixture-value']];",
)
_PHP_COMPUTED_DEFINE_REPROS = (
    b"<?php $k='pass'.'word'; define($k,'fixture-value');",
    b"<?php define(base64_decode('cGFzc3dvcmQ='),'fixture-value');",
    b"<?php define('pass'.'word', 'fixture-value');",
    b"<?php define( /* public */ strtolower('PASSWORD'), /* public */ 'fixture-value');",
    b"<?php define(\"$key\", 'fixture-value');",
    b"<?php define($cfg[$key], 'fixture-value');",
    b"<?php \\define(($cfg[$key]), 'fixture-value');",
    b"<?php $f = 'define'; $f($key, 'fixture-value');",
)


def _php_unicode_escaped_decoder_callable() -> bytes:
    escaped = b"".join(b"\\u{" + f"{byte:06x}".encode("ascii") + b"}" for byte in b"base64_decode")
    return b'"' + escaped + b'"'


_PHP_BASE64_CALLABLE_EXPRESSIONS = (
    b"'base64_decode'",
    b"('base64_decode')",
    b"['base64_decode'][0]",
    b"['base64_decode','public'][0]",
    b"['public','base64_decode'][1]",
    b"array('base64_decode')[0]",
    b"array('base64_decode','public')[0]",
    b"array('public','base64_decode')[1]",
    _php_unicode_escaped_decoder_callable(),
)
_PHP_BASE64_COMMENT_PREFIXES = (
    b"<?php // '\n $x=base64_decode(",
    b"<?php /* ' */ $x=base64_decode(",
    b"<?php # '\n $x=base64_decode(",
)
_PHP_BASE64_HTML_PREFIXES = (
    b"HTML ' left open <?php $x=base64_decode(",
    b"<?php ?>HTML ' left open <?php $x=base64_decode(",
)
_PHP_BASE64_IGNORED_BYTES = (b"!", b"-", b"_", b"?", b" ")
_PHP_BASE64_SYNTHETIC_CREDENTIALS = (
    b"password=fixture-value",
    b"https://fixture:example@host.invalid/path",
    b"fixtureheader.fixturepayload.fixturesignature",
    b"ghp_" + b"a" * 24,
)


def _php_noisy_base64(ignored: bytes, value: bytes) -> bytes:
    encoded = base64.b64encode(value)
    return ignored.join(encoded[index : index + 3] for index in range(0, len(encoded), 3))


def _php_base64_callable_repro(expression: bytes, ignored: bytes, value: bytes) -> bytes:
    return b"<?php " + expression + b"('" + _php_noisy_base64(ignored, value) + b"');"


def _php_base64_prefixed_call_repro(prefix: bytes, ignored: bytes, value: bytes) -> bytes:
    return prefix + b"'" + _php_noisy_base64(ignored, value) + b"');"


_PHP_BASE64_CALLABLE_SPLIT_REPROS = tuple(
    _php_base64_callable_repro(expression, ignored, _PHP_BASE64_SYNTHETIC_CREDENTIALS[0])
    for expression in _PHP_BASE64_CALLABLE_EXPRESSIONS
    for ignored in _PHP_BASE64_IGNORED_BYTES
)
_PHP_BASE64_CALLABLE_REPROS = tuple(
    _php_base64_callable_repro(expression, ignored, credential)
    for expression in _PHP_BASE64_CALLABLE_EXPRESSIONS
    for ignored in _PHP_BASE64_IGNORED_BYTES
    for credential in (_PHP_BASE64_SYNTHETIC_CREDENTIALS[0],)
)
_PHP_BASE64_SPECIAL_CREDENTIAL_REPROS = tuple(
    _php_base64_callable_repro(_PHP_BASE64_CALLABLE_EXPRESSIONS[0], ignored, credential)
    for ignored in _PHP_BASE64_IGNORED_BYTES
    for credential in _PHP_BASE64_SYNTHETIC_CREDENTIALS[1:]
)
_PHP_BASE64_COMMENT_SPLIT_REPROS = tuple(
    _php_base64_prefixed_call_repro(prefix, ignored, _PHP_BASE64_SYNTHETIC_CREDENTIALS[0])
    for prefix in _PHP_BASE64_COMMENT_PREFIXES
    for ignored in _PHP_BASE64_IGNORED_BYTES
)
_PHP_BASE64_COMMENT_REPROS = tuple(
    _php_base64_prefixed_call_repro(prefix, ignored, credential)
    for prefix in _PHP_BASE64_COMMENT_PREFIXES
    for ignored in _PHP_BASE64_IGNORED_BYTES
    for credential in (_PHP_BASE64_SYNTHETIC_CREDENTIALS[0],)
)
_PHP_BASE64_HTML_REPROS = tuple(
    _php_base64_prefixed_call_repro(prefix, ignored, _PHP_BASE64_SYNTHETIC_CREDENTIALS[0])
    for prefix in _PHP_BASE64_HTML_PREFIXES
    for ignored in _PHP_BASE64_IGNORED_BYTES
)
_PHP_PARSER_RECENT_REPROS = (
    b"<?php $c->setParameter(value: ('fixture'), name : 'database_password');",
    b"<?php $c->setParameter(value: ('' . 'fixture'), name: 'database_password');",
    b"<?php $c->setParameter(value: ('' . 'fixture'), flag: true, name : 'database_password');",
    b"<?php $c->setParameter(value: 'fixture', public: true, name: 'database_password');",
    b"<?php $decode=('base64_decode'); $x=$decode('cGFzc3dvcmQ-9Zml4dHVyZQ');",
    b"<?php $decode='base64_decode'; $DECODE='public'; $x=$decode('cGFzc3dvcmQ-9Zml4dHVyZQ');",
    b"<?php $decode='base64_decode'; if(false) $decode='public'; "
    b"$x=$decode('cGFzc3dvcmQ-9Zml4dHVyZQ');",
    b"<?php $decode='base64_decode'; $decode == 'public'; $x=$decode('cGFzc3dvcmQ-9Zml4dHVyZQ');",
    b"<?php $decode='base64'.'_decode'; $x=$decode('cGFzc3dvcmQ-9Zml4dHVyZQ');",
    b"<?php $decode=('base64').'_decode'; $x=$decode('cG-Fz-c3-dv-cm-Q9-Zm-l4-dH-Vy-ZQ==');",
    b"<?php $decode /* alias */ = /* alias */ 'base64_decode'; "
    b"$x=$decode('cGFzc3dvcmQ-9Zml4dHVyZQ');",
    b"<?php $decode=\"base64\\x5fdecode\"; $x=$decode('cGFzc3dvcmQ-9Zml4dHVyZQ');",
    b"<?php $decode=\"\\u{62}ase64\\u{5f}decode\"; $x=$decode('cGFzc3dvcmQ-9Zml4dHVyZQ');",
    b"<?php $name='decode'; $decode='base64_decode'; $$name('cG-Fz-c3-dv-cm-Q9-Zm-l4-dH-Vy-ZQ==');",
    b"<?php $name='decode'; $decode='base64_decode'; "
    b"${$name}('cG-Fz-c3-dv-cm-Q9-Zm-l4-dH-Vy-ZQ==');",
    b"<?php $callables=['decode'=>'base64_decode']; "
    b"$callables['decode']('cG-Fz-c3-dv-cm-Q9-Zm-l4-dH-Vy-ZQ==');",
    b"<?php $callables=['decode'=>'base64_decode']; "
    b"($callables['decode'])('cG-Fz-c3-dv-cm-Q9-Zm-l4-dH-Vy-ZQ==');",
    b"<?php $name='decode'; $decode='base64_decode'; $$name('cGFzc3!dvcmQ9Zml4dHVyZS12YWx1ZQ==');",
    b"<?php $name='decode'; $decode='base64_decode'; "
    b"${$name}('cGFzc3!dvcmQ9Zml4dHVyZS12YWx1ZQ==');",
    b"<?php $callables=['decode'=>'base64_decode']; "
    b"$callables['decode']('cGFzc3!dvcmQ9Zml4dHVyZS12YWx1ZQ==');",
    b"<?php $callables=['decode'=>'base64_decode']; "
    b"($callables['decode'])('cGFzc3!dvcmQ9Zml4dHVyZS12YWx1ZQ==');",
    b"<?php $c->setParameter(value: ('' . 123), name: 'database_password');",
    b"<?php $c->setParameter(value: ('' . chr(102)), name: 'database_password');",
    *_PHP_BASE64_CALLABLE_REPROS,
    *_PHP_BASE64_SPECIAL_CREDENTIAL_REPROS,
    *_PHP_BASE64_COMMENT_REPROS,
    *_PHP_BASE64_HTML_REPROS,
    b"<?php $" + b"x" * 130 + b"='base64_decode'; $" + b"x" * 130 + b"('cGFzc3dvcmQ-9Zml4dHVyZQ');",
    b'{"p\\u0061ssword"' + b" " * 1024 + b':"fixture-value"}',
)
_PHP_PARSER_BYPASS_REPROS = (
    *_PHP_BASE64_CALLABLE_SPLIT_REPROS,
    *_PHP_BASE64_COMMENT_SPLIT_REPROS,
    b'{"p\\u0061ssword":"fixture-value"}',
    b"""<?php $config = ["pass" . "word" => "fixture-value"];""",
    b"""<?php $config = ["pa" . "ssword" => "fixture-value"];""",
    b"""<?php $config = ["pa" . "ssw\\x6frd" => "fixture-value"];""",
    b"""<?php $config = ["public" . $key => "fixture-value"];""",
    b"<?php [$password] = ['fixture-value'];",
    b"<?php list($password) = ['fixture-value'];",
    b"<?php foreach (['fixture-value'] as $password) {}",
    b"<?php foreach (['fixture-value'] as $cfg['password']) {}",
    b"<?php foreach (['fixture-value'] as $object->password) {}",
    b"<?php ('de'.'fine')('pass'.'word','fixture-value');",
    b"<?php $a='\\\\define'; ($a)('pass'.'word','fixture-value');",
    b"<?php $cfg[`printf password`] = 'fixture-value';",
    b"<?php $cfg = [('pass' . 'word') => 'fixture-value'];",
    b"<?php list($cfg['password']) = ['fixture-value'];",
    b"<?php [$cfg['password']] = ['fixture-value'];",
    b'<?php define(...["PASSWORD", "fixture-value"]);',
    b'<?php parse_str("password=fixture-value", $arr);',
    b"<?php use function define as put; put('PASSWORD', 'fixture-value');",
    b"<?php list($obj->password) = ['fixture-value'];",
    b"<?php foreach (['fixture-value'] as $public => $password) {}",
    b"<?php foreach (['fixture-value'] as $public => $cfg[$key]) {}",
    b"<?php $cfg = [('pa') . ('ssword') => 'fixture-value'];",
    b"<?php $x=`'`; $password = 'fixture';",
    b'<?php $x=`"`; $password = "fixture";',
    b"<?php $x=`printf \\'`; $password = 'fixture';",
    b"<?php /* ' */ $cfg['password'] = 'fixture-value';",
    b'<?php /* " */ $cfg["password"]="fixture-value";',
    b"<?php # '\n $cfg['password'] = 'fixture-value';",
    b'<?php // "\n $cfg["password"]="fixture-value";',
    b"text's // <?php $cfg['password'] = 'fixture-value';",
    b'<?php ?> " <?php $cfg["password"]="fixture-value";',
    b"<?php $container->setParameter('database_password', 'literal-secret');",
    b"<?php parse_str('pass' . 'word=fixture-value', $cfg);",
    b"<?php parse_str(base64_decode('cGFzc3dvcmQ9Zml4dHVyZS12YWx1ZQ=='), $cfg);",
    b'<?php json_decode(\'{"pass" . "word":"fixture-value"}\');',
    b"<?php $container->setParameter('database_password'," + b" " * 600 + b"'fixture');",
    b"<?php $cfg = [('pa') " + b" " * 600 + b". " + b" " * 600 + b"('ssword') => 'fixture-value'];",
    b"<?php parse_str('pass' . " + b" " * 600 + b"'word=fixture-value', $cfg);",
    b"<?php json_decode('{\"pass' . " + b" " * 600 + b'\'word":"fixture-value"}\');',
    b"<?php " + b" " * 600 + b"$container->setParameter('database_password', 'fixture');",
    b"<?php parse_str('pa%73sword=fixture-value', $cfg);",
    b"<?php $cfg = [hex2bin('70617373776f7264') => 'fixture-value'];",
    b"<?php $container->setParameter(('database_password'), 'fixture');",
    b"<?php $container->setParameter('database_' . 'password'," + b" " * 600 + b"'fixture');",
    b"<?php $container->setParameter(value: 'fixture', name: 'database_password');",
    b"<?php parse_str(hex2bin('70617373776f72643d66697874757265'), $cfg);",
    b"<?php parse_str(urldecode('pa%73sword=fixture-value'), $cfg);",
    b"<?php parse_str(str_rot13('cnffjbeq=svkgher'), $cfg);",
    b"<?php $suffix='ssword=fixture'; parse_str('pa'.$suffix,$cfg);",
    b"<?php $decoded=base64_decode('cGFzc3dvcmQ9Zml4dHVyZQ');",
    b"<?php $decoded=base64_decode('cGFzc3dvcmQ-9Zml4dHVyZQ');",
    b"<?php $decoded=base64_decode('aHR0cHM6Ly9maXh0dXJlOmV4YW1wbGVAaG9zdC5pbnZhbGlkLw==');",
    b"<?php $decoded=base64_decode('Z2hwX2FhYWFhYWFhYWFhYWFhYWFhYWFh');",
    b"<?php $decoded=base64_decode('YWFhYWFhYWEuYmJiYmJiYmIuY2NjY2NjY2M=');",
    b"<?php use function base64_decode as decode; $x=decode('cGFzc3dvcmQ-9Zml4dHVyZQ');",
    b"<?php $decode='base64_decode'; $x=$decode('cGFzc3dvcmQ-9Zml4dHVyZQ');",
    b"<?php json_decode(base64_decode('eyJwYXNzd29yZCI6ImZpeHR1cmUifQ=='), true);",
    b"<?php json_decode(hex2bin('7b2270617373776f7264223a2266697874757265227d'), true);",
    b'<?php unserialize(\'a:1:{s:8:"password";s:7:"fixture";}\');',
    b"<config><password>fixture-value</password></config>",
    b"<?php parse_str(strrev('eulav-erutxif=drowssap'), $cfg);",
    b"<?php parse_str(pack('H*', '70617373776f72643d66697874757265'), $cfg);",
    b'<?php json_decode(strrev(\'}"erutxif":"drowssap"{\'), true);',
    b"<?php $s=base64_decode('cGFzc3dvcmQ9Zml4dHVyZQ=='); parse_str($s,$cfg);",
    b"<?php $s=base64_decode('eyJwYXNzd29yZCI6ImZpeHR1cmUifQ=='); $cfg=json_decode($s,true);",
    b"<?php use function parse_str as p; p('pa%73sword=fixture',$cfg);",
    b"<?php use function base64_decode as decode; "
    b"parse_str(decode('cGFzc3dvcmQ9Zml4dHVyZQ=='),$cfg);",
    b"<?php $cfg = [strrev('drowssap') => 'fixture'];",
    b"<?php $cfg = array(strrev('drowssap') => 'fixture');",
    b"<?php $cfg = array /* public */ (strrev('drowssap') => 'fixture');",
    b"<?php $cfg = [chr(112).chr(97).chr(115).chr(115).chr(119).chr(111) "
    b".chr(114).chr(100) => 'fixture'];",
    b"<?php $c->setParameter(value: ('fixture'), name: 'database_password');",
    b"<?php $c->setParameter(value: ('fixture#'), name: 'database_password');",
    b"<?php $c->setParameter(value: ('fixture/*'), name: 'database_password');",
    b"<?php $c->setParameter(value: ('fixture'), name: 'pa'.'ssword');",
    b'<?php $c->setParameter(value: ("fixture"), name: "pa\\x73sword");',
    b"<?php $c->setParameter(value: strval('fixture'), name: 'database_password');",
    b"<?php $c->setParameter(value: 'fixture' /* public */, name: 'database_password');",
    b"<?php $c->setParameter(value: 'fixture', /* public */ name: 'database_password');",
    b"<?php $c->setParameter(value: 'fixture'," + b" " * 600 + b"name: 'database_password');",
    *_PHP_PARSER_RECENT_REPROS,
    b'<config><add key="password" value="fixture-value" /></config>',
    b'<config><property name="password">fixture-value</property></config>',
    b'<config><entry key="password">fixture-value</entry></config>',
    b"<!-- <password>fixture-value</password> -->",
    b'<config><property name="password" value="fixture"/></config>',
    b'<property name="password" value=">>>"/>',
    b'<!DOCTYPE config [<!ELEMENT config (#PCDATA)><!ENTITY password "fixture">]>'
    b"<config>&password;</config>",
    b'<config><password value="fixture"/></config>',
    b"<config><" + b"x" * 300 + b"password>fixture</" + b"x" * 300 + b"password></config>",
    b"<?php echo '<password>fixture-value</password>'; ?>",
)


def _test_two_chunk_split_positions(content: bytes) -> range | tuple[int, ...]:
    if len(content) <= 512:
        return range(len(content) + 1)
    positions = {0, len(content)}
    for index, byte in enumerate(content):
        if byte not in b" \t\r\n":
            positions.add(index)
            positions.add(index + 1)
    return tuple(sorted(positions))


def test_long_fixture_split_positions_scale_with_significant_bytes() -> None:
    token = b"<?php $cfg['password'] = 'fixture-value';"
    padding = b" " * 4096
    content = token + padding + token
    positions = _test_two_chunk_split_positions(content)
    significant_bytes = sum(byte not in b" \t\r\n" for byte in content)

    assert isinstance(positions, tuple)
    assert len(positions) <= 2 * significant_bytes + 2
    assert len(positions) < len(content) // 4
    assert len(token) in positions
    assert len(token) + len(padding) in positions


@pytest.mark.parametrize(
    "content",
    (
        *_PHP_COMPUTED_TAG_REPROS,
        *_PHP_COMPUTED_HEREDOC_REPROS,
        *_PHP_COMPUTED_FOREACH_REPROS,
        *_PHP_COMPUTED_OPAQUE_CALL_REPROS,
        *_PHP_COMPUTED_DESTRUCTURE_REPROS,
        *_PHP_COMPUTED_DEFINE_REPROS,
    ),
)
def test_computed_assignment_context_regressions_at_every_split(content: bytes) -> None:
    for split in _test_two_chunk_split_positions(content):
        scanner = _SecretContentScanner()
        assert scanner.feed(content[:split]) or scanner.feed(content[split:])
    assert _scan_in_chunks(content, 1)


@pytest.mark.parametrize("content", _PHP_PARSER_BYPASS_REPROS)
def test_reviewed_php_parser_bypasses_fail_closed_at_every_split(content: bytes) -> None:
    for split in _test_two_chunk_split_positions(content):
        scanner = _SecretContentScanner()
        assert scanner.feed(content[:split]) or scanner.feed(content[split:])
    assert _scan_in_chunks(content, 1)


@pytest.mark.parametrize(
    "content",
    (
        *_PHP_BASE64_CALLABLE_REPROS,
        *_PHP_BASE64_SPECIAL_CREDENTIAL_REPROS,
        *_PHP_BASE64_COMMENT_REPROS,
        *_PHP_BASE64_HTML_REPROS,
    ),
)
@pytest.mark.parametrize("chunk_size", [1, 3, 17, 65536])
def test_php_decoder_callable_and_comment_noise_is_detected_across_chunks(
    content: bytes, chunk_size: int
) -> None:
    assert _scan_in_chunks(content, chunk_size)


def test_php_literal_callable_name_overflow_fails_closed() -> None:
    payload = b'<?php "' + b"public" * 700 + b'"(' + b"'public');"
    scanner = _SecretContentScanner()
    assert scanner.feed(payload)


@pytest.mark.parametrize(
    "content",
    [
        b"""<?php $config = ["public" . "_name" => "fixture-value"];""",
        b"""<?php $label = "pass" . "word";""",
        b"""<?php $config = ["public" . "_name" => "fixture-value", "title" => "Public"];""",
        b"<?php $cfg = [('public' . '_name') => 'fixture-value'];",
        b'<?php parse_str("public=label", $arr);',
        b"<?php $container->setParameter('public_name', 'Public');",
        b"<?php $c->setParameter(value: ('fixture#'), name: 'public_name');",
        b"<?php $c->setParameter(value: ('fixture/*'), name: 'public_name');",
    ],
)
def test_public_static_php_string_concatenations_remain_safe(content: bytes) -> None:
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert not scanner.feed(content[:split])
        assert not scanner.feed(content[split:])
    assert not _scan_in_chunks(content, 1)


@pytest.mark.parametrize(
    ("encoded", "decoded"),
    [
        (
            b"aHR0cHM6Ly9maXh0dXJlOmV4YW1wbGVAaG9zdC5pbnZhbGlkLw==",
            "https://fixture:example@host.invalid/",
        ),
        (b"Z2hwX2FhYWFhYWFhYWFhYWFhYWFhYWFh", "ghp_aaaaaaaaaaaaaaaa"),
        (b"YWFhYWFhYWEuYmJiYmJiYmIuY2NjY2NjY2M=", "aaaaaaaa.bbbbbbbb.cccccccc"),
    ],
)
def test_base64_decoding_uses_shared_credential_detector(encoded: bytes, decoded: str) -> None:
    assert contains_credential_like(decoded)
    assert _SecretContentScanner._contains_transformed_secret_value(encoded)


@pytest.mark.parametrize("transform", ["unicode", "percent", "reverse", "rot13", "base64", "hex"])
def test_transformed_standalone_credentials_use_shared_detector(transform: str) -> None:
    credential = b"https://fixture:example@host.invalid/"
    if transform == "unicode":
        encoded = b"\\u0068" + credential[1:]
    elif transform == "percent":
        encoded = b"https%3A%2F%2Ffixture%3Aexample%40host.invalid%2F"
    elif transform == "reverse":
        encoded = credential[::-1]
    elif transform == "rot13":
        encoded = codecs.encode(credential.decode("ascii"), "rot_13").encode("ascii")
    elif transform == "base64":
        encoded = base64.b64encode(credential)
    else:
        encoded = credential.hex().encode("ascii")

    assert contains_credential_like(credential.decode("ascii"))
    assert _SecretContentScanner._contains_transformed_secret_value(encoded)
    content = b"<?php echo '" + encoded + b"';"
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert scanner.feed(content[:split]) or scanner.feed(content[split:])


@pytest.mark.parametrize("transform", ["reverse", "rot13"])
@pytest.mark.parametrize(
    "credential",
    [
        b"https://fixture:example@host.invalid/path",
        b"Bearer fixture_bearer_value_123456789",
        b"fixtureheader.fixturepayload.fixturesignature",
        b"ghp_fixturetoken123456",
        b"AKIA1234567890123456",
        b"-----BEGIN RSA " + b"PRIVATE KEY-----",
        b"database_password=fixture-value",
    ],
)
def test_reverse_and_rot13_cover_shared_credential_vocabulary(
    transform: str, credential: bytes
) -> None:
    if transform == "reverse":
        encoded = credential[::-1]
    else:
        encoded = codecs.encode(credential.decode("ascii"), "rot_13").encode("ascii")

    assert _SecretContentScanner._contains_transformed_secret_value(encoded)


def test_large_plain_gap_skips_reverse_and_rot13_prefilter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    content = b"<?php $password" + b" " * _LONG_STREAM_GAP_BYTES

    def unexpected_rot13_decode(*args: object, **kwargs: object) -> object:
        pytest.fail("plain whitespace must bypass the reverse and ROT13 transform pass")

    assert filesystem._TRANSFORMED_CREDENTIAL_SYNTAX_PATTERN.search(content) is None
    monkeypatch.setattr(codecs, "decode", unexpected_rot13_decode)
    assert not _SecretContentScanner._contains_transformed_secret_value(content, check_raw=False)


@pytest.mark.parametrize("lvalue", _PHP_COMPUTED_LVALUES)
@pytest.mark.parametrize("operator", [b"==", b"===", b"!=", b"!==", b"=>"])
def test_computed_comparisons_and_array_keys_with_variable_rhs_are_read_only(
    lvalue: bytes, operator: bytes
) -> None:
    content = b"<?php [" + lvalue + b" " + operator + b" $expected];"
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert not scanner.feed(content[:split])
        assert not scanner.feed(content[split:])
    assert not _scan_in_chunks(content, 1)


@pytest.mark.parametrize(
    "content",
    [
        b"http:// <?php echo $cfg[$key]; ?>",
        b"<?php // public ?><?php echo $cfg[$key]; ?>",
        b"<?php /* ?> <? $cfg[$key] = 'public'; */ echo 'public';",
        b'<?php $title = "<?php $cfg[$key] = public";',
        b"<?php [$cfg[$key]] == $expected;",
        b"<?php list($cfg[$key]);",
        b"<?php [$cfg['public_name']] = ['public'];",
        b"<?php list($cfg['public_name']) = ['public'];",
        b"<?php define($key, '');",
        b"<?php define(strtolower('PUBLIC_NAME'), '' /* public */);",
        b"<?php define(strtolower('PASSWORD'), '' /* public */);",
        b"<?php define('PASSWORD', '' /* public */);",
        b"<?php define('pass'.'word', '');",
        b"<?php define('PUBLIC_NAME', 'public');",
        b"<?php defined($key); constant($key);",
        b"<?php $f = 'define'; $f($key, '');",
        b"<?php mycall_user_func('define', $key, 'public');",
        b"<?php custom_assert($value);",
        b"<?php foreach ($items as $item) { echo $cfg[$key]; }",
        b"<?php foreach ($items as $cfg['public_name']) { }",
        b"<?php mydefine('PUBLIC_NAME', 'public');",
        b"<?php mydefine($cfg[$key], 'public');",
        b"<?php customdefine($cfg[$key], 'public');",
        b"<?php \\define('PUBLIC_NAME', 'public');",
    ],
)
def test_computed_assignment_context_safe_controls_at_every_split(content: bytes) -> None:
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert not scanner.feed(content[:split])
        assert not scanner.feed(content[split:])
    assert not _scan_in_chunks(content, 1)


@pytest.mark.parametrize("lvalue", _PHP_COMPUTED_LVALUES)
@pytest.mark.parametrize("operator", [b"=", b".=", b"??=", b"/="])
def test_computed_key_assignments_fail_closed_at_every_split(
    lvalue: bytes, operator: bytes
) -> None:
    content = b"<?php " + lvalue + b" /* public */ " + operator + b" 'fixture-value';"
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert scanner.feed(content[:split]) or scanner.feed(content[split:])
    assert _scan_in_chunks(content, 1)


@pytest.mark.parametrize("lvalue", _PHP_COMPUTED_LVALUES)
@pytest.mark.parametrize("tail", [b";", b" == 'public';", b" !== 'public';", b" ?? 'public';"])
def test_read_only_computed_keys_remain_safe(lvalue: bytes, tail: bytes) -> None:
    content = b"<?php echo " + lvalue + tail + b" $title = 'public';"
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert not scanner.feed(content[:split])
        assert not scanner.feed(content[split:])
    assert not _scan_in_chunks(content, 1)


@pytest.mark.parametrize("lvalue", _PHP_COMPUTED_LVALUES)
@pytest.mark.parametrize("tail", [b" /* public */;", b" ?>public content"])
def test_computed_key_empty_value_remains_safe(lvalue: bytes, tail: bytes) -> None:
    assert not _scan_in_chunks(b"<?php " + lvalue + b" = ''" + tail, 1)


@pytest.mark.parametrize(
    "operator", [b"+=", b"-=", b"*=", b"%=", b"**=", b"&=", b"|=", b"^=", b"<<=", b">>="]
)
def test_remaining_computed_key_compound_operators(operator: bytes) -> None:
    assert _scan_in_chunks(b"<?php $cfg[$key] " + operator + b" 23;", 1)


def test_array_literal_does_not_hide_nested_computed_assignment() -> None:
    assert _scan_in_chunks(b"<?php $items = [$cfg[$key] = 'fixture-value'];", 1)


@pytest.mark.parametrize(
    ("chunk_size", "long_gap"),
    [(1, False), (7, False), (257, True), (65536, True)],
)
def test_computed_key_long_expression_and_assignment_gaps_are_bounded(
    chunk_size: int, long_gap: bool
) -> None:
    gap_bytes = _LONG_STREAM_GAP_BYTES if long_gap else 4097
    comment_repetitions = 5000 if long_gap else 16
    content = (
        b"<?php $cfg[strtolower('PASS"
        + b" " * gap_bytes
        + b"WORD')]"
        + b" /* "
        + b" public ] <? " * comment_repetitions
        + b" */ "
        + b" " * gap_bytes
        + b"= 'fixture-value';"
    )
    # Keep one-byte streaming adversarial while bounding test cost. The large
    # (>64 KiB) gap and repeated comment bait remain covered with larger chunks.
    assert (len(content) + chunk_size - 1) // chunk_size <= 10_000
    assert _scan_in_chunks(content, chunk_size)
    scanner = _SecretContentScanner()
    assert not scanner.feed(b"<?php $cfg[strtolower('")
    for _ in range(1000):
        assert not scanner.feed(b"public expression")
        assert len(scanner._computed_keys._stack) <= 128
        assert len(scanner._computed_keys._operator) <= 2
    assert scanner.feed(b"')] = 'fixture-value';")


@pytest.mark.parametrize("name", _SHARED_SECRET_NAMES)
@pytest.mark.parametrize("quoted", [False, True])
def test_shared_secret_key_names_at_every_split(name: bytes, quoted: bool) -> None:
    assert is_secret_key(name.decode())
    content = (b'"' + name.upper() + b'"' if quoted else name) + b" = 'fixture-value';"
    assert _looks_secret(content)
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert scanner.feed(content[:split]) or scanner.feed(content[split:])
    assert _scan_in_chunks(content, 1)


@pytest.mark.parametrize("content", _PHP_ASSIGNMENT_REPROS)
def test_php_pending_key_association_at_every_split(content: bytes) -> None:
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert scanner.feed(content[:split]) or scanner.feed(content[split:])
    assert _scan_in_chunks(content, 1)


@pytest.mark.parametrize(
    "content",
    [
        b"<?php $cfg['password'] = '';",
        b'<?php $cfg["token"] = "";',
        b"<?php $GLOBALS['DB_PASSWORD'] = '';",
        b"<?php $password /* <? */ = '';",
        b"<?php $password // <?=\n = '';",
        b"<?php $cfg['public_hint'] = 'public-label';",
        b"<?php $cfg['public_name'] = 'public-label';",
        b"<?php $cfg['item_count'] = 3;",
        b"<?php $cfg['password']['nested'] = '';",
        b"<?php $cfg['password'][$indexes['public']] = '';",
        b"<?php $cfg['password']; $title = 'public-label';",
        b"access_count = 3;",
        b"public_label = 'public-label';",
    ],
)
def test_pending_key_safe_near_misses_at_every_split(content: bytes) -> None:
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert not scanner.feed(content[:split])
        assert not scanner.feed(content[split:])


@pytest.mark.parametrize("name", [b"item_count", b"access_count", b"public_name", b"public_label"])
def test_shared_name_union_keeps_nonsecret_identifiers_safe(name: bytes) -> None:
    assert not is_secret_key(name.decode())
    assert not _looks_secret(name + b" = 'public-label';")
    assert not _looks_secret(b'"' + name + b'" : "public-label"')


def test_pending_array_key_retains_bounded_state_through_long_comments() -> None:
    scanner = _SecretContentScanner()
    assert not scanner.feed(b"<?php $cfg['password' /*")
    for _ in range(1000):
        assert not scanner.feed(b" <? <?= filler ")
        assert len(scanner._assignment_token) <= 128
        assert len(scanner._quoted_key_token) <= 128
    assert not scanner.feed(b"*/ ] // <?=\n")
    for _ in range(1000):
        assert not scanner.feed(b" \t\n")
    assert scanner.feed(b"= 'fixture-value';")


@pytest.mark.parametrize("name", [b"x" * 300 + b"password", b"password" + b"x" * 300])
@pytest.mark.parametrize("bracketed", [False, True])
def test_shared_secret_compound_identifiers_are_not_truncated(name: bytes, bracketed: bool) -> None:
    assert is_secret_key(name.decode())
    content = (b"<?php $cfg['" + name + b"']" if bracketed else name) + b" = 'fixture-value';"
    scanner = _SecretContentScanner()
    for byte in content:
        found = scanner.feed(bytes((byte,)))
        assert len(scanner._assignment_token) <= 128
        assert len(scanner._quoted_key_token) <= 128
        if found:
            break
    assert found


def test_long_nested_secret_index_retains_constant_state() -> None:
    scanner = _SecretContentScanner()
    assert not scanner.feed(b"<?php $cfg['password']['")
    for _ in range(1000):
        assert not scanner.feed(b"public-index ")
        assert len(scanner._assignment_token) <= 128
        assert len(scanner._quoted_key_token) <= 128
    assert scanner.feed(b"'] = 'fixture-value';")


@pytest.mark.parametrize(
    "name",
    ["to\u212aen", "pa\u017f\u017fword", "credent\u0130al", "service.password", "service password"],
)
def test_quoted_key_classification_matches_shared_helper(name: str) -> None:
    assert is_secret_key(name)
    content = ("<?php $cfg['" + name + "'] = 'fixture-value';").encode()
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert scanner.feed(content[:split]) or scanner.feed(content[split:])
    assert _scan_in_chunks(content, 1)


# PHP manual, Assignment Operators: arithmetic, bitwise, string and coalesce.
_PHP_COMPOUND_OPERATORS = (
    b".=",
    b"??=",
    b"+=",
    b"-=",
    b"*=",
    b"/=",
    b"%=",
    b"**=",
    b"&=",
    b"|=",
    b"^=",
    b"<<=",
    b">>=",
)
_PHP_SECRET_LVALUES = (
    b"$password",
    b"$cfg['password']",
    b"$GLOBALS['DB_PASSWORD']",
    b"$cfg['password']['nested']",
    b"$cfg['password'][$indexes['public']]",
    b"$password['nested']",
    b"$password[$indexes['public']]",
)


def _compound_payload(lvalue: bytes, operator: bytes, gap: bytes = b" ") -> bytes:
    value = b"'fixture-value'" if operator in (b".=", b"??=", b"&=", b"|=", b"^=") else b"23"
    return b"<?php " + lvalue + gap + operator + b" /* <? */ " + value + b";"


@pytest.mark.parametrize("operator", _PHP_COMPOUND_OPERATORS)
@pytest.mark.parametrize("lvalue", _PHP_SECRET_LVALUES)
@pytest.mark.parametrize("gap", [b"", b" ", b" /* <? */ "])
def test_php_compound_secret_assignments_at_every_split(
    lvalue: bytes, operator: bytes, gap: bytes
) -> None:
    content = _compound_payload(lvalue, operator, gap)
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert scanner.feed(content[:split]) or scanner.feed(content[split:])
    assert _scan_in_chunks(content, 1)


@pytest.mark.parametrize("operator", [b".=", b"??=", b"&=", b"|=", b"^="])
@pytest.mark.parametrize("lvalue", _PHP_SECRET_LVALUES)
@pytest.mark.parametrize("empty", [b"''", b'""'])
def test_php_empty_compound_value_controls(lvalue: bytes, operator: bytes, empty: bytes) -> None:
    content = b"<?php " + lvalue + b" " + operator + b" /* <? */ " + empty + b"; echo 'public';"
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert not scanner.feed(content[:split])
        assert not scanner.feed(content[split:])
    assert not _scan_in_chunks(content, 1)


@pytest.mark.parametrize("operator", _PHP_COMPOUND_OPERATORS)
@pytest.mark.parametrize("lvalue", _PHP_SECRET_LVALUES)
def test_php_nonsecret_compound_assignment_controls(lvalue: bytes, operator: bytes) -> None:
    public = lvalue.replace(b"password", b"public_name").replace(b"DB_PASSWORD", b"PUBLIC_NAME")
    content = _compound_payload(public, operator)
    if b"$indexes" in public:
        # Renaming an ancestor cannot establish the runtime final key's name.
        assert _scan_in_chunks(content, 1)
        return
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert not scanner.feed(content[:split])
        assert not scanner.feed(content[split:])
    assert not _scan_in_chunks(content, 1)


@pytest.mark.parametrize(
    "prefix", [b".", b"??", b"+", b"-", b"*", b"/", b"%", b"**", b"&", b"|", b"^", b"<<", b">>"]
)
@pytest.mark.parametrize("lvalue", _PHP_SECRET_LVALUES)
def test_php_nonassignment_operator_controls(lvalue: bytes, prefix: bytes) -> None:
    content = b"<?php " + lvalue + b" " + prefix + b" 'public-label';"
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert not scanner.feed(content[:split])
        assert not scanner.feed(content[split:])
    assert not _scan_in_chunks(content, 1)


@pytest.mark.parametrize("lvalue", _PHP_SECRET_LVALUES)
@pytest.mark.parametrize("operator", [b".=", b"??="])
def test_empty_compound_value_cannot_hide_nonempty_expression(
    lvalue: bytes, operator: bytes
) -> None:
    content = b"<?php " + lvalue + b" " + operator + b" '' /* <? */ . 'fixture-value';"
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert scanner.feed(content[:split]) or scanner.feed(content[split:])
    assert _scan_in_chunks(content, 1)


@pytest.mark.parametrize("lvalue", [b"$password", b"$cfg['password']"])
def test_compound_assignment_long_gaps_keep_bounded_state(lvalue: bytes) -> None:
    scanner = _SecretContentScanner()
    assert not scanner.feed(b"<?php " + lvalue + b" /*")
    for _ in range(1000):
        assert not scanner.feed(b" public <? ")
    assert not scanner.feed(b"*/ ??=")
    for _ in range(1000):
        assert not scanner.feed(b" \t\n")
        assert len(scanner._assignment_operator) <= 2
        assert len(scanner._quoted_key_operator) <= 2
        assert len(scanner._assignment_token) <= 128
        assert len(scanner._quoted_key_token) <= 128
    assert scanner.feed(b"'fixture-value';")


_PHP_OBJECT_SECRET_LVALUES = (
    b'$cfg["password"]->value',
    b'$cfg->{"password"}',
    b"$cfg->password->value",
    b"$password->value",
    b"$password->\xc3\xa9",
    b'$cfg["password"]->value["leaf"]->next',
    b'$password->{"public"}->value',
    b'$cfg["password"]->{$names["public"]}->value',
    b"$password->$public_name->value",
    b'$cfg->{"password"}[$indexes["public"]]->value',
    b'$password->{$names["public"]}["leaf"]',
    b"$cfg->{$password}",
    b"${'password'}",
    b'${"password"}->value',
    b"${$password}",
)
_PHP_ESCAPED_SECRET_LVALUES = (
    rb'$cfg["\x74oken"]',
    rb'$cfg["\164oken"]',
    rb'$cfg["\u{74}oken"]',
    rb'$cfg->{"\x70assword"}',
    rb'${"\x70assword"}',
    rb'$cfg["\x74\x6f\x6b\x65\x6e"]->value',
    rb'$cfg["to\u{212A}en"]',
    rb'$cfg["credent\xc4\xb0al"]',
)


@pytest.mark.parametrize("lvalue", (*_PHP_OBJECT_SECRET_LVALUES, *_PHP_ESCAPED_SECRET_LVALUES))
@pytest.mark.parametrize("operator", (b"=", *_PHP_COMPOUND_OPERATORS))
def test_php_object_braced_and_escaped_secret_keys_at_every_split(
    lvalue: bytes, operator: bytes
) -> None:
    content = _compound_payload(lvalue, operator)
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert scanner.feed(content[:split]) or scanner.feed(content[split:])
    assert _scan_in_chunks(content, 1)


@pytest.mark.parametrize("lvalue", _PHP_OBJECT_SECRET_LVALUES)
@pytest.mark.parametrize("operator", [b"=", b".=", b"??="])
def test_php_object_empty_value_controls(lvalue: bytes, operator: bytes) -> None:
    content = b"<?php " + lvalue + b" " + operator + b" ''; echo 'public';"
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert not scanner.feed(content[:split])
        assert not scanner.feed(content[split:])
    assert not _scan_in_chunks(content, 1)


@pytest.mark.parametrize("lvalue", _PHP_OBJECT_SECRET_LVALUES)
@pytest.mark.parametrize("operator", [b"=", b".=", b"??=", b"/="])
def test_php_nonsecret_object_property_controls(lvalue: bytes, operator: bytes) -> None:
    public = lvalue.replace(b"password", b"public_name")
    content = _compound_payload(public, operator)
    if any(dynamic in public for dynamic in (b"$names", b"$indexes", b"->$", b"{$")):
        assert _scan_in_chunks(content, 1)
        return
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert not scanner.feed(content[:split])
        assert not scanner.feed(content[split:])
    assert not _scan_in_chunks(content, 1)


@pytest.mark.parametrize(
    "lvalue",
    [
        rb'$cfg["\x70ublic"]',
        rb'$cfg["\160ublic"]',
        rb'$cfg["\u{70}ublic"]',
        rb'$cfg["t\x78oken"]',
        rb'$cfg["\x074oken"]',
        rb"$cfg['\x74oken']",
        rb'$cfg->{"\x70ublic"}',
        rb'${"\x70ublic"}',
    ],
)
def test_php_escaped_public_key_controls(lvalue: bytes) -> None:
    content = b"<?php " + lvalue + b" .= 'public-label';"
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert not scanner.feed(content[:split])
        assert not scanner.feed(content[split:])
    assert not _scan_in_chunks(content, 1)


@pytest.mark.parametrize(
    "lvalue",
    [b"$password?->value", b'$cfg["password"]?->{"public"}->value', b'$cfg?->{"password"}?->value'],
)
@pytest.mark.parametrize("later_secret", [False, True])
def test_php_nullsafe_reads_preserve_later_assignment_detection(
    lvalue: bytes, later_secret: bool
) -> None:
    later = b"$token" if later_secret else b"$public_name"
    content = b"<?php " + lvalue + b"; " + later + b" = 'fixture-value';"
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert (scanner.feed(content[:split]) or scanner.feed(content[split:])) is later_secret
    assert _scan_in_chunks(content, 1) is later_secret


@pytest.mark.parametrize("lvalue", [b"$password", b'$cfg["password"]'])
def test_long_object_property_and_dynamic_chain_has_bounded_state(lvalue: bytes) -> None:
    scanner = _SecretContentScanner()
    assert not scanner.feed(b"<?php " + lvalue + b"->")
    for _ in range(1000):
        assert not scanner.feed(b"public_name")
        assert len(scanner._assignment_token) <= 128
        assert len(scanner._quoted_key_token) <= 128
    assert not scanner.feed(b"->{'")
    for _ in range(1000):
        assert not scanner.feed(b"public-index")
        assert len(scanner._quoted_key_escape) <= 9
    assert scanner.feed(b"'}['leaf'] .= 'fixture-value';")


def _scan_in_chunks(content: bytes, chunk_size: int = 257) -> bool:
    scanner = _SecretContentScanner()
    return any(
        scanner.feed(content[offset : offset + chunk_size])
        for offset in range(0, len(content), chunk_size)
    )


def test_define_secret_name_is_detected_past_fixed_overlap() -> None:
    content = b"<?php define(" + b" " * 5000 + b"'DB_PASSWORD', 'fixture-value');"

    assert _scan_in_chunks(content)


def test_define_secret_identifier_split_across_chunk_boundary() -> None:
    content = b"<?php define('DB_PASS" + b"WORD', 'fixture-value');"

    assert _scan_in_chunks(content, chunk_size=7)


def test_define_secret_name_with_comments_before_open_paren() -> None:
    block_comment = b"<?php define /*" + b"comment" * 40 + b"*/ ('DB_PASSWORD', 'fixture-value');"
    adjacent_comment = b"<?php define/* comment */('DB_PASSWORD', 'fixture-value');"
    line_comment = b"<?php define // comment\n ('DB_PASSWORD', 'fixture-value');"
    hash_comment = b"<?php define # comment\n ('DB_PASSWORD', 'fixture-value');"

    assert _scan_in_chunks(block_comment, chunk_size=11)
    assert _scan_in_chunks(adjacent_comment, chunk_size=5)
    assert _scan_in_chunks(line_comment, chunk_size=9)
    assert _scan_in_chunks(hash_comment, chunk_size=9)


def test_define_secret_name_with_comments_inside_call() -> None:
    samples = (
        b"<?php define(/* before */ 'DB_PASSWORD', 'fixture-value');",
        b"<?php define('DB_PASSWORD' /* between */, 'fixture-value');",
        b"<?php define('DB_PASSWORD', // between\n 'fixture-value');",
    )

    assert all(_scan_in_chunks(sample, chunk_size=7) for sample in samples)


def test_secret_path_classification_covers_nested_and_dynamic_env_names() -> None:
    assert _is_secret_path("config/.env.custom")
    assert _is_secret_path("nested/credentials.json")
    assert _is_secret_path("private.key")
    assert not _is_secret_path("public/index.php")


def test_non_secret_define_is_not_classified_by_define_scanner() -> None:
    content = b"<?php define('APP_ROOT', '/srv/app');"

    assert not _scan_in_chunks(content)


@pytest.mark.parametrize("chunk_size", [1, 7, 257, 4096])
@pytest.mark.parametrize(
    "content",
    [
        b"DB_PASSWORD" + b" " * 9000 + b"=fixture-value",
        b"'client_secret'" + b"\t" * 9000 + b"=> 'fixture-value'",
        b'"authorization' + b"\r\n " * 3000 + b'" : "fixture-value"',
        b"api-key =" + b"\v\f" * 4500 + b"fixture-value",
        b"token = '" + b" " * 9000 + b"fixture-value'",
    ],
    ids=["before-separator", "after-key-quote", "before-key-quote", "after-separator", "value"],
)
def test_assignment_whitespace_cannot_outgrow_chunk_overlap(
    content: bytes, chunk_size: int
) -> None:
    assert _scan_in_chunks(content, chunk_size)


@pytest.mark.parametrize(
    "content",
    [
        b'{"password": "fixture-value"}',
        b"DB_PASSWD=fixture-value",
        b"private_key => fixture-value",
        b"database-url: fixture-value",
        b"-----BEGIN RSA " + b"PRIVATE KEY-----",
        b"AKIA" + b"A" * 16 + b"\n",
        b"define /* ) ( */ ('CLIENT_SECRET', 'fixture-value');",
    ],
)
def test_secret_markers_detected_at_every_two_chunk_split(content: bytes) -> None:
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert scanner.feed(content[:split]) or scanner.feed(content[split:])


@pytest.mark.parametrize(
    "content",
    [
        b"passphrase=fixture-value",
        b"secret_key=fixture-value",
        b"connection_string=fixture-value",
        b"dsn=fixture-value",
        b"password=" + b'",fixture-value"',
        b"token=" + b"'}fixture-value'",
    ],
)
def test_canonical_credential_names_and_quoted_punctuation_detected_at_every_split(
    content: bytes,
) -> None:
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert scanner.feed(content[:split]) or scanner.feed(content[split:])


@pytest.mark.parametrize(
    "content",
    [
        b"aws_access_key_id=fixture-value",
        b"$password /* comment */ = 'fixture-value';",
        b"'client_secret' /* comment */ => 'fixture-value'",
        b"$password // comment\n = 'fixture-value';",
        b"$password # comment\n = 'fixture-value';",
        b"'aws-access-key-id' => 'fixture-value'",
        b"<?php $label = 'password //'; $to" + b"ken = 'fixture-value';\n",
        b"<?php $label = 'password /*'; $to" + b"ken = 'fixture-value';\n",
        b"<?php $label = 'the password //'; $to" + b"ken = 'fixture-value';\n",
        b"// 'foo\ntoken=fixture",
        b"/* 'foo */\ntoken=fixture",
        b"<?php // password /*\n$to" + b"ken = 'fixture-value';\n",
        b"Don't panic\n<?php $pass" + b"word = 'fixture-value';\n",
        b"Don't panic <?php $pass" + b"word = 'fixture-value';\n",
        b'<?php /* {"pass' + b'word": "fixture-value"} */',
        b'<?php // {"pass' + b'word": "fixture-value"}\n',
        b'<?php /* {"pass' + b'word": "\'fixture-value"} */',
        b"<?php /* '\"pass" + b'word": "fixture-value"\' */',
        b"<?php /* 'pass" + b"word' => '\nfixture-value' */",
        b"<?php // 'pass" + b"word' /* comment */ => 'fixture-value'\n",
        b'<?php /* "token" "pass' + b'word": "fixture-value" */',
        b"<?php // 'token' /*\n// {'pass" + b"word': 'fixture-value'}\n",
        b"sk_live_" + b"a" * 24,
        b"gho_" + b"a" * 24,
        b"github_pat_" + b"a" * 24,
        b"xoxb-" + b"a" * 24,
        b"sk-" + b"a" * 24,
    ],
)
def test_adversarial_secret_markers_detected_at_every_split(content: bytes) -> None:
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert scanner.feed(content[:split]) or scanner.feed(content[split:])
    assert _scan_in_chunks(content, 1)


def test_provider_token_at_stream_validation_boundary() -> None:
    content = b"x" * (64 * 1024 - 5) + b"sk_live_" + b"a" * 24
    assert _scan_in_chunks(content, 64 * 1024)


@pytest.mark.parametrize("chunk_size", [256, 64 * 1024])
def test_php_tag_resets_html_quote_before_long_assignment(chunk_size: int) -> None:
    content = (
        b"Don't panic <?php $pass"
        + b"word"
        + b" " * _LONG_STREAM_GAP_BYTES
        + b"= 'fixture-value';\n"
    )
    assert _scan_in_chunks(content, chunk_size)


@pytest.mark.parametrize("chunk_size", [256, 64 * 1024])
def test_short_echo_tag_resets_html_quote_before_long_assignment(chunk_size: int) -> None:
    content = (
        b"Don't panic <?= $pass"
        + b"word"
        + b" " * _LONG_STREAM_GAP_BYTES
        + b"= 'fixture-value'; ?>"
    )
    assert _scan_in_chunks(content, chunk_size)


@pytest.mark.parametrize("chunk_size", [256, 64 * 1024])
def test_commented_quoted_key_with_long_assignment_gap(chunk_size: int) -> None:
    content = (
        b'<?php /* {"pass' + b'word"' + b" " * _LONG_STREAM_GAP_BYTES + b': "\'fixture-value"} */'
    )
    assert _scan_in_chunks(content, chunk_size)


def test_hyphenated_aws_key_name_at_stream_validation_boundary() -> None:
    prefix = b"<?php $options = ['"
    content = b"x" * (64 * 1024 - len(prefix) - len(b"aws-access-key"))
    content += prefix + b"aws-access-key-id' => 'fixture-value'"
    assert _scan_in_chunks(content, 64 * 1024)


@pytest.mark.parametrize(
    "token",
    [b"sk_live_", b"gho_", b"github_pat_", b"xoxb-", b"sk-"],
)
def test_p03_mirror_and_p04_source_share_provider_token_exclusion(token: bytes) -> None:
    content = token + b"a" * 24
    assert _looks_secret(content)
    assert _scan_in_chunks(content, 3)


def test_public_css_class_shared_helper_match_is_conservatively_excluded() -> None:
    content = b'<div class="task-container">public</div>'
    assert not _looks_secret(content)
    assert contains_credential_like(content.decode())  # embedded sk-container
    assert _scan_in_chunks(content, 3)
    assert not _scan_in_chunks(b'<div class="task-card">public</div>', 3)


@pytest.mark.parametrize(
    "content",
    [
        b"const public_name = 'public-label';",
        b"token" + b" " * 9000 + b"description",
        b"password = ''\npublic content",
        b"<?php $options = ['token' => /* public */ ''];",
        b"define('APP_ROOT', '/srv/app');",
        b"public content " * 9000,
    ],
    ids=[
        "identifier-suffix",
        "no-separator",
        "empty-value",
        "commented-empty-value",
        "public-define",
        "large-public",
    ],
)
def test_assignment_scanner_keeps_legitimate_controls(content: bytes) -> None:
    assert not _scan_in_chunks(content, 17)


@pytest.mark.parametrize("chunk_size", [1, 7, 257])
def test_php_array_arrow_operator_does_not_make_empty_value_a_secret(chunk_size: int) -> None:
    assert not _scan_in_chunks(b"'token' => ''", chunk_size)
    assert _scan_in_chunks(b"'token' => 'fixture-value'", chunk_size)


def test_long_pending_assignment_retains_constant_state() -> None:
    scanner = _SecretContentScanner()
    assert not scanner.feed(b"authorization")
    for _ in range(256):
        assert not scanner.feed(b" " * 4096)
        assert len(scanner._credentials._prefix) <= 12
        assert len(scanner._assignment_token) <= 128
    assert scanner.feed(b"=fixture-value")
    assert scanner.feed(b"public content")


@pytest.mark.parametrize(
    "text",
    [
        "http://fixture:example-value@host.invalid/",
        "HTTPS://fixture:example-value@host.invalid/",
        "aaaaaaaa.bbbbbbbb.cccccccc",
        "Bearer " + "a" * 20,
        "Bearer\u00a0" + "a" * 20,
        "Bearer\x1c" + "a" * 20,
        "ſk-" + "a" * 8,
        "prefix-sk-" + "a" * 8,
        "xoxb-" + "a" * 8,
        "ghp_" + "a" * 8,
        "github_pat_" + "a" * 8,
        "-----BEGIN " + "PUBLIC " * 1000 + "PRIVATE KEY-----",
    ],
    ids=[
        "http",
        "https",
        "jwt",
        "bearer",
        "unicode-space",
        "control-space",
        "unicode-prefix",
        "embedded-token",
        "slack",
        "github",
        "github-pat",
        "long-pem",
    ],
)
def test_shared_helper_positive_matches_every_split(text: str) -> None:
    assert contains_credential_like(text)
    content = text.encode()
    # Long spans are covered with tiny chunks below; all splits here cover
    # the bounded candidate variants without quadratic long-file work.
    splits = range(len(content) + 1) if len(content) < 200 else (0, 7, 4096, len(content))
    for split in splits:
        scanner = _SecretContentScanner()
        assert scanner.feed(content[:split]) or scanner.feed(content[split:])
    assert _scan_in_chunks(content, 1)


@pytest.mark.parametrize(
    "content",
    [
        b"https://example.invalid/public",
        b"http://fixture:@host.invalid/",
        b"http://:example-value@host.invalid/",
        b"aaaaaaaa.bbbbbbb.cccccccc",
        b"aaaaaaa.bbbbbbbb.cccccccc",
        b"aaaaaaaa.bbbbbbbb.ccccccc",
        b"Bearer " + b"a" * 19,
        b"nonBearer " + b"a" * 20,
        b"nonAKIA" + b"A" * 16,
        b"sk-" + b"a" * 7,
        b'<div class="task-card">public</div>',
    ],
)
def test_shared_helper_near_misses_remain_safe_at_every_split(content: bytes) -> None:
    assert not contains_credential_like(content.decode())
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert not scanner.feed(content[:split])
        assert not scanner.feed(content[split:])


@pytest.mark.parametrize(
    "content",
    [
        b"http://" + b"u" * 100_000 + b":" + b"p" * 100_000 + b"@host.invalid",
        b"a" * 100_000 + b"." + b"b" * 100_000 + b"." + b"c" * 8,
        b"Bearer" + b" \t\n" * 40_000 + b"a" * 20,
    ],
    ids=["long-url", "long-jwt", "long-bearer"],
)
def test_long_shared_candidates_are_never_dropped(content: bytes) -> None:
    assert contains_credential_like(content.decode())
    assert _scan_in_chunks(content, 3)


def test_long_safe_file_with_tiny_chunks_has_bounded_state() -> None:
    scanner = _SecretContentScanner()
    for _ in range(10_000):
        assert not scanner.feed(b"public ")
        assert len(scanner._credentials._prefix) <= 12
        assert len(scanner._credentials._url) <= 4
        assert len(scanner._credentials._pem) <= 16
        assert len(scanner._credentials._tokens) <= 32


def test_fstat_failure_closes_both_opened_descriptors(monkeypatch: pytest.MonkeyPatch) -> None:
    closed: list[int] = []
    monkeypatch.setattr(os, "dup", lambda descriptor: 101)
    monkeypatch.setattr(os, "open", lambda *args, **kwargs: 102)

    def fail_stat(descriptor: int) -> os.stat_result:
        raise OSError("injected fstat failure")

    monkeypatch.setattr(os, "fstat", fail_stat)
    monkeypatch.setattr(os, "close", closed.append)

    with pytest.raises(filesystem.FilesystemSourceError, match="opened safely"):
        filesystem._open_relative_regular_file(100, "safe.txt")

    assert closed == [102, 101]


def test_directory_listing_stops_at_global_budget_before_materializing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = filesystem.LinuxFilesystemBackupSource.__new__(filesystem.LinuxFilesystemBackupSource)
    source.limits = filesystem.FilesystemSourceLimits(max_entries=3)
    source._root_fd = -1
    consumed: list[int] = []
    closed: list[int] = []

    class EndlessDirectory:
        def __enter__(self) -> EndlessDirectory:
            return self

        def __exit__(self, *args: object) -> None:
            pass

        def __iter__(self) -> Iterator[SimpleNamespace]:
            for number in range(1000):
                consumed.append(number)
                yield SimpleNamespace(name=f"file-{number}")

    monkeypatch.setattr(filesystem, "_open_relative_directory", lambda *args: 101)
    monkeypatch.setattr(os, "fstat", lambda descriptor: None)
    monkeypatch.setattr(os, "scandir", lambda descriptor: EndlessDirectory())
    monkeypatch.setattr(os, "close", closed.append)

    with pytest.raises(filesystem.FilesystemSourceError, match="entry limit"):
        tuple(source._iter_posix_entries())

    assert consumed == [0, 1, 2]
    assert closed == [101]


@dataclass
class _MemoryFile:
    content: bytes
    position: int = 0
    short_read: int = 4096
    replace_on_rewind: bytes | None = None
    closed: bool = False

    def read(self, descriptor: int, size: int) -> bytes:
        assert descriptor == 102
        result = self.content[self.position : self.position + min(size, self.short_read)]
        self.position += len(result)
        return result

    def rewind(self, descriptor: int, offset: int, whence: int) -> int:
        assert (descriptor, offset, whence) == (102, 0, os.SEEK_SET)
        self.position = 0
        if self.replace_on_rewind is not None:
            self.content = self.replace_on_rewind
        return 0


def _memory_source(
    monkeypatch: pytest.MonkeyPatch, payload: bytes, *, relative_path: str = "public.txt"
) -> tuple[
    filesystem.LinuxFilesystemBackupSource, BackupTarget, filesystem.FilesystemEntry, _MemoryFile
]:
    """Exercise real content methods with deterministic descriptor I/O on any OS."""
    source = filesystem.LinuxFilesystemBackupSource.__new__(filesystem.LinuxFilesystemBackupSource)
    source._root_fd = -1
    source.limits = filesystem.FilesystemSourceLimits(chunk_bytes=257)
    source._stream_budget = filesystem._CaptureByteBudget(source.limits.max_total_bytes)
    baseline = BaselineEntry(
        relative_path,
        "file",
        len(payload),
        0o644,
        0,
        0,
        sha256=hashlib.sha256(payload).hexdigest(),
    )
    source._revision_entries = {baseline.relative_path: baseline}
    metadata = cast(
        os.stat_result,
        SimpleNamespace(
            st_mode=stat.S_IFREG | 0o644,
            st_size=len(payload),
            st_dev=1,
            st_ino=1,
            st_nlink=1,
            st_uid=0,
            st_gid=0,
            st_mtime_ns=1,
            st_ctime_ns=1,
        ),
    )
    entry = filesystem._entry_from_stat(
        baseline.relative_path,
        metadata,
        entry_type=filesystem.FilesystemEntryType.FILE,
        classification=filesystem.FilesystemEntryClass.SAFE_FILE,
    )
    target = BackupTarget("tenant", "application", "test", "filesystem://fixture", "target")
    memory = _MemoryFile(payload)
    monkeypatch.setattr(source, "_validate_target", lambda target: None)
    monkeypatch.setattr(source, "_check_root_identity", lambda: None)
    monkeypatch.setattr(source, "iter_entries", lambda target: iter([entry]))
    monkeypatch.setattr(filesystem, "_open_relative_regular_file", lambda *args: 102)
    monkeypatch.setattr(os, "read", memory.read)
    monkeypatch.setattr(os, "lseek", memory.rewind)
    monkeypatch.setattr(os, "fstat", lambda descriptor: metadata)
    monkeypatch.setattr(os, "close", lambda descriptor: setattr(memory, "closed", True))
    return source, target, entry, memory


def test_stream_blocks_are_checked_before_first_release_on_any_platform(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source, target, entry, memory = _memory_source(monkeypatch, b"A" * 70000)
    memory.replace_on_rewind = b"password=fixture-value".ljust(70000, b"B")
    emitted: list[bytes] = []
    with pytest.raises(filesystem.FilesystemSourceError, match="content changed during streaming"):
        for chunk in source.iter_file_chunks(target, entry):
            emitted.append(chunk)
    assert emitted == []
    assert memory.closed


def test_stream_late_mutation_yields_only_already_verified_blocks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source, target, entry, memory = _memory_source(monkeypatch, b"A" * 131072)
    stream = source.iter_file_chunks(target, entry)
    emitted: list[bytes] = []
    # Consume the first verified block (including its final partial chunk).
    while sum(map(len, emitted)) < 65536:
        emitted.append(next(stream))
    memory.content = memory.content[:65536] + b"password=fixture-value".ljust(65536, b"B")
    with pytest.raises(filesystem.FilesystemSourceError, match="content changed during streaming"):
        emitted.append(next(stream))
    assert b"".join(emitted) == b"A" * 65536
    assert memory.closed


@pytest.mark.parametrize("operation", ["read", "stream", "snapshot", "capture"])
def test_content_methods_check_baseline_even_with_unchanged_stat(
    monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    source, target, entry, memory = _memory_source(monkeypatch, b"AAAA")
    memory.content = b"BBBB"
    with pytest.raises(
        filesystem.FilesystemSourceError, match="content differs from captured revision"
    ):
        if operation == "read":
            source.read_file(target, entry)
        elif operation == "stream":
            next(source.iter_file_chunks(target, entry))
        elif operation == "snapshot":
            source.snapshot(target)
        else:
            source.capture(target)
    assert memory.closed


def test_stream_short_reads_preserve_bounded_chunks_and_legitimate_content(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = b"public content " * 10000
    source, target, entry, memory = _memory_source(monkeypatch, payload)
    memory.short_read = 113
    chunks = list(source.iter_file_chunks(target, entry))
    assert b"".join(chunks) == payload
    assert all(0 < len(chunk) <= 257 for chunk in chunks)
    assert memory.closed


def test_full_secret_preflight_finishes_before_stream_releases_any_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = b"A" * 65536 + b" password" + b" " * 9000 + b"=fixture-value"
    source, target, entry, memory = _memory_source(monkeypatch, payload)
    emitted: list[bytes] = []
    with pytest.raises(filesystem.FilesystemSourceError, match="excluded secret"):
        for chunk in source.iter_file_chunks(target, entry):
            emitted.append(chunk)
    assert emitted == []
    assert memory.closed


def test_shared_stream_budget_cannot_overcommit_concurrently() -> None:
    budget = filesystem._CaptureByteBudget(100)
    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(executor.map(lambda _: _account_sixty_bytes(budget), range(2)))
    assert sorted(outcomes) == ["accepted", "rejected"]
    assert budget.consumed_bytes == 60


def test_streaming_same_file_again_does_not_reset_source_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source, target, entry, memory = _memory_source(monkeypatch, b"A" * 60)
    source.limits = filesystem.FilesystemSourceLimits(max_file_bytes=100, max_total_bytes=100)
    source._stream_budget = filesystem._CaptureByteBudget(source.limits.max_total_bytes)
    assert b"".join(source.iter_file_chunks(target, entry)) == b"A" * 60
    memory.position = 0
    with pytest.raises(filesystem.FilesystemSourceError, match="total size limit"):
        tuple(source.iter_file_chunks(target, entry))


def _account_sixty_bytes(budget: filesystem._CaptureByteBudget) -> str:
    try:
        budget.account(60)
    except filesystem.FilesystemSourceError:
        return "rejected"
    return "accepted"


@pytest.mark.parametrize("operation", ["read", "stream", "snapshot", "capture"])
@pytest.mark.parametrize(
    "payload",
    [
        *_PHP_ASSIGNMENT_REPROS,
        *_PHP_COMPUTED_TAG_REPROS,
        *_PHP_COMPUTED_DESTRUCTURE_REPROS,
        *_PHP_COMPUTED_DEFINE_REPROS,
        *_PHP_PARSER_BYPASS_REPROS,
        *(b"<?php " + lvalue + b" = 'fixture-value';" for lvalue in _PHP_COMPUTED_LVALUES),
        *(
            _compound_payload(lvalue, operator)
            for lvalue in (*_PHP_OBJECT_SECRET_LVALUES, *_PHP_ESCAPED_SECRET_LVALUES)
            for operator in (b"=", b".=")
        ),
        *(
            _compound_payload(lvalue, operator)
            for lvalue in _PHP_SECRET_LVALUES
            for operator in (b".=", b"??=", b"/=")
        ),
        *(name + b" = 'fixture-value';" for name in _SHARED_SECRET_NAMES),
        b"Bearer ----bearer" + b"a" * 10,
        b"Bearer ....Bearer" + b"a" * 10,
        b"<?php $password = '' . 'fixture-value';",
        b"<?php $password = '' /* <? */ . 'fixture-value';",
        b"<?php $password = '' /* ?> <? */ . 'fixture-value';",
        b"$password = '' /* <? */ . 'fixture-value';",
        b"<?php $options = ['token' => '' . 'fixture-value'];",
        b"<?php $password = '   ' . 'fixture-value';",
        b"<?php $options = ['token' => '   ' . 'fixture-value'];",
        b"http://fixture:example-value@host.invalid/",
        b"aaaaaaaa.bbbbbbbb.cccccccc",
        b"Bearer " + b"a" * 20,
        b"sk-" + b"a" * 8,
        b"passphrase=fixture-value",
        b"secret_key=fixture-value",
        b"connection_string=fixture-value",
        b"dsn=fixture-value",
        b"password=" + b'",fixture-value"',
        b"token=" + b"'}fixture-value'",
        b"aws_access_key_id=fixture-value",
        b"$password /* comment */ = 'fixture-value';",
        b"'client_secret' /* comment */ => 'fixture-value'",
        b"sk_live_" + b"a" * 24,
        b"gho_" + b"a" * 24,
        b"github_pat_" + b"a" * 24,
        b"xoxb-" + b"a" * 24,
        b"sk-" + b"a" * 24,
        b"'aws-access-key-id' => 'fixture-value'",
        b"<?php $label = 'password //'; $to" + b"ken = 'fixture-value';\n",
        b"<?php $label = 'password /*'; $to" + b"ken = 'fixture-value';\n",
        b"<?php $label = 'the password //'; $to" + b"ken = 'fixture-value';\n",
        b"// 'foo\ntoken=fixture",
        b"/* 'foo */\ntoken=fixture",
        b"<?php // password /*\n$to" + b"ken = 'fixture-value';\n",
        b"Don't panic\n<?php $pass" + b"word = 'fixture-value';\n",
        b"Don't panic <?php $pass" + b"word = 'fixture-value';\n",
        b'<?php /* {"pass' + b'word": "fixture-value"} */',
        b'<?php // {"pass' + b'word": "fixture-value"}\n',
        b'<?php /* {"pass' + b'word": "\'fixture-value"} */',
        b"<?php /* '\"pass" + b'word": "fixture-value"\' */',
        b"<?php /* 'pass" + b"word' => '\nfixture-value' */",
        b"<?php // 'pass" + b"word' /* comment */ => 'fixture-value'\n",
        b'<?php /* "token" "pass' + b'word": "fixture-value" */',
        b"<?php // 'token' /*\n// {'pass" + b"word': 'fixture-value'}\n",
        pytest.param(
            b"Don't panic <?php $pass"
            + b"word"
            + b" " * _LONG_STREAM_GAP_BYTES
            + b"= 'fixture-value';\n",
            id="html-php-long-gap",
        ),
        pytest.param(
            b"Don't panic <?= $pass"
            + b"word"
            + b" " * _LONG_STREAM_GAP_BYTES
            + b"= 'fixture-value'; ?>",
            id="html-short-echo-long-gap",
        ),
        pytest.param(
            b'<?php /* {"pass'
            + b'word"'
            + b" " * _LONG_STREAM_GAP_BYTES
            + b': "\'fixture-value"} */',
            id="commented-quoted-long-gap",
        ),
    ],
)
def test_secret_content_never_enters_any_backup_content_path(
    monkeypatch: pytest.MonkeyPatch, operation: str, payload: bytes
) -> None:
    source, target, _, memory = _memory_source(monkeypatch, payload)
    entry = next(source.iter_entries(target))
    if operation == "read":
        with pytest.raises(filesystem.FilesystemSourceError, match="excluded secret"):
            source.read_file(target, entry)
    elif operation == "stream":
        with pytest.raises(filesystem.FilesystemSourceError, match="excluded secret"):
            next(source.iter_file_chunks(target, entry))
    elif operation == "snapshot":
        with pytest.raises(filesystem.FilesystemSourceError, match="no safe files"):
            source.snapshot(target)
    else:
        source.root = Path("/fixture")
        source._root_identity = (1, 1)
        capture = source.capture(target)
        assert capture.entries[0].classification is filesystem.FilesystemEntryClass.SECRET_EXCLUDED
        assert capture.entries[0].sha256 is None
    assert memory.closed


@pytest.mark.parametrize("operation", ["read", "stream", "snapshot", "capture"])
@pytest.mark.parametrize("payload", _PHP_PARSER_RECENT_REPROS)
def test_recent_parser_regressions_fail_closed_in_every_source_path(
    monkeypatch: pytest.MonkeyPatch, operation: str, payload: bytes
) -> None:
    source, target, _, memory = _memory_source(monkeypatch, payload)
    entry = next(source.iter_entries(target))
    if operation == "read":
        with pytest.raises(filesystem.FilesystemSourceError, match="excluded secret"):
            source.read_file(target, entry)
    elif operation == "stream":
        with pytest.raises(filesystem.FilesystemSourceError, match="excluded secret"):
            next(source.iter_file_chunks(target, entry))
    elif operation == "snapshot":
        with pytest.raises(filesystem.FilesystemSourceError, match="no safe files"):
            source.snapshot(target)
    else:
        source.root = Path("/fixture")
        source._root_identity = (1, 1)
        capture = source.capture(target)
        assert capture.entries[0].classification is filesystem.FilesystemEntryClass.SECRET_EXCLUDED
        assert capture.entries[0].sha256 is None
    assert memory.closed


def test_baseline_exclusion_cannot_be_overridden_by_caller_supplied_safe_entry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source, target, entry, memory = _memory_source(monkeypatch, b"private fixture")
    source._revision_entries[entry.relative_path] = replace(
        source._revision_entries[entry.relative_path], classification="excluded-secret", sha256=None
    )
    assert source._classify_metadata(entry.relative_path, os.fstat(102)).classification is (
        filesystem.FilesystemEntryClass.SECRET_EXCLUDED
    )
    with pytest.raises(filesystem.FilesystemSourceError, match="excluded secret"):
        source.read_file(target, entry)
    with pytest.raises(filesystem.FilesystemSourceError, match="excluded secret"):
        next(source.iter_file_chunks(target, entry))
    assert memory.position == 0


def test_forged_safe_classification_cannot_read_metadata_only_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = b'<appSettings><add key="password" value="fixture-value" /></appSettings>'
    source, target, entry, memory = _memory_source(
        monkeypatch, payload, relative_path="example.xml"
    )
    metadata = os.fstat(102)
    assert source._classify_metadata("example.xml", metadata).classification is (
        filesystem.FilesystemEntryClass.CONFIG_METADATA_ONLY
    )

    forged = replace(entry, classification=filesystem.FilesystemEntryClass.SAFE_FILE)
    with pytest.raises(filesystem.FilesystemSourceError, match="not readable"):
        source.read_file(target, forged)
    with pytest.raises(filesystem.FilesystemSourceError, match="not readable"):
        tuple(source.iter_file_chunks(target, forged))
    assert memory.position == 0


@pytest.mark.parametrize("operation", ["read", "snapshot", "capture"])
def test_bounded_content_methods_preserve_legitimate_control(
    monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    payload = b"public fixture"
    source, target, entry, memory = _memory_source(monkeypatch, payload)
    if operation == "read":
        assert source.read_file(target, entry) == payload
    elif operation == "snapshot":
        assert source.snapshot(target)[0].payload == payload
    else:
        source.root = Path("/fixture")
        source._root_identity = (1, 1)
        assert source.capture(target).entries[0].sha256 == hashlib.sha256(payload).hexdigest()
    assert memory.closed


@pytest.mark.parametrize("operation", ["read", "stream", "snapshot", "capture"])
@pytest.mark.parametrize(
    "payload",
    [
        b"<?php $cfg['public_name'] = 'public-label';",
        b"<?php $obj->{'public_name'} = 'public-label';",
        b"<?php ${'public_name'} = 'public-label';",
        b"<?php $cfg[123] = 'public-label';",
        b"<?php echo $cfg[strtolower('PASSWORD')]; $title = 'public-label';",
        b"<?php echo $obj->{$key}; $title = 'public-label';",
        b"<?php #[A] function f() { echo $cfg[$key]; }",
        b"<?php [$cfg['public_name']] = ['public'];",
        b"<?php [$cfg[$key] => $expected];",
        b"<?php $cfg[$key] === $expected;",
        b"<?php define('PUBLIC_NAME', 'public');",
        b"<?php define(strtolower('PASSWORD'), '');",
    ],
)
def test_computed_key_route_public_and_read_only_controls(
    monkeypatch: pytest.MonkeyPatch, operation: str, payload: bytes
) -> None:
    source, target, entry, memory = _memory_source(monkeypatch, payload)
    memory.short_read = 1
    if operation == "read":
        assert source.read_file(target, entry) == payload
    elif operation == "stream":
        assert b"".join(source.iter_file_chunks(target, entry)) == payload
    elif operation == "snapshot":
        assert source.snapshot(target)[0].payload == payload
    else:
        source.root = Path("/fixture")
        source._root_identity = (1, 1)
        assert source.capture(target).entries[0].sha256 == hashlib.sha256(payload).hexdigest()
    assert memory.closed


def test_late_computed_key_assignment_rejected_before_first_stream_byte(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = b" " * 65536 + b"<?php $cfg['pass'.'word'] = 'fixture-value';"
    source, target, entry, memory = _memory_source(monkeypatch, payload)
    emitted: list[bytes] = []
    with pytest.raises(filesystem.FilesystemSourceError, match="excluded secret"):
        for chunk in source.iter_file_chunks(target, entry):
            emitted.append(chunk)
    assert emitted == []
    assert memory.closed


@pytest.mark.parametrize("operation", ["read", "stream", "snapshot", "capture"])
def test_reversed_named_argument_gap_larger_than_source_chunk_fails_closed(
    monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    # Keep the hostile gap just beyond the reader chunk to cover cross-chunk state.
    chunk_bytes = 64 * 1024
    payload = (
        b"<?php $c->setParameter(value: 'fixture',"
        + b" " * (chunk_bytes + 2048)
        + b"name: 'database_password');"
    )
    source, target, entry, memory = _memory_source(monkeypatch, payload)
    source.limits = filesystem.FilesystemSourceLimits(chunk_bytes=chunk_bytes)
    memory.short_read = chunk_bytes
    if operation == "read":
        with pytest.raises(filesystem.FilesystemSourceError, match="excluded secret"):
            source.read_file(target, entry)
    elif operation == "stream":
        emitted: list[bytes] = []
        with pytest.raises(filesystem.FilesystemSourceError, match="excluded secret"):
            for chunk in source.iter_file_chunks(target, entry):
                emitted.append(chunk)
        assert emitted == []
    elif operation == "snapshot":
        with pytest.raises(filesystem.FilesystemSourceError, match="no safe files"):
            source.snapshot(target)
    else:
        source.root = Path("/fixture")
        source._root_identity = (1, 1)
        capture = source.capture(target)
        assert capture.entries[0].classification is filesystem.FilesystemEntryClass.SECRET_EXCLUDED
        assert capture.entries[0].sha256 is None
    assert memory.closed


@pytest.mark.parametrize(
    "tail",
    (
        _PHP_COMPUTED_TAG_REPROS[0],
        _PHP_COMPUTED_TAG_REPROS[4],
        _PHP_COMPUTED_HEREDOC_REPROS[0],
        _PHP_COMPUTED_FOREACH_REPROS[0],
        _PHP_COMPUTED_OPAQUE_CALL_REPROS[0],
        _PHP_COMPUTED_DESTRUCTURE_REPROS[0],
        _PHP_COMPUTED_DESTRUCTURE_REPROS[1],
        _PHP_COMPUTED_DEFINE_REPROS[0],
        _PHP_COMPUTED_DEFINE_REPROS[1],
        _PHP_PARSER_BYPASS_REPROS[0],
        _PHP_PARSER_BYPASS_REPROS[1],
        _PHP_PARSER_BYPASS_REPROS[2],
        _PHP_PARSER_BYPASS_REPROS[4],
        _PHP_PARSER_BYPASS_REPROS[5],
        _PHP_PARSER_BYPASS_REPROS[7],
        _PHP_PARSER_BYPASS_REPROS[9],
        _PHP_PARSER_BYPASS_REPROS[12],
        _PHP_PARSER_BYPASS_REPROS[13],
        _PHP_PARSER_BYPASS_REPROS[14],
        _PHP_PARSER_BYPASS_REPROS[15],
        _PHP_PARSER_BYPASS_REPROS[16],
        *(payload for index, payload in enumerate(_PHP_PARSER_BYPASS_REPROS) if index != 3),
    ),
)
def test_late_computed_context_assignments_release_no_stream_bytes(
    monkeypatch: pytest.MonkeyPatch, tail: bytes
) -> None:
    source, target, entry, memory = _memory_source(monkeypatch, b" " * 65536 + tail)
    emitted: list[bytes] = []
    with pytest.raises(filesystem.FilesystemSourceError, match="excluded secret"):
        for chunk in source.iter_file_chunks(target, entry):
            emitted.append(chunk)
    assert emitted == []
    assert memory.closed


@pytest.mark.parametrize("separator", [b"----", b"....", b"----.", b"~~~~"])
@pytest.mark.parametrize("nested", [b"Bearer", b"bearer", b"bEaReR"])
def test_bearer_overlapping_candidate_is_retained_at_every_split(
    separator: bytes, nested: bytes
) -> None:
    content = b"Bearer " + separator + nested + b"a" * 10
    assert contains_credential_like(content.decode())
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert scanner.feed(content[:split]) or scanner.feed(content[split:])
    assert _scan_in_chunks(content, 1)


@pytest.mark.parametrize(
    "content",
    [
        b"<?php $password = '' . 'fixture-value';",
        b"<?php $options = ['token' => '' . 'fixture-value'];",
        b"<?php $password = '   ' . 'fixture-value';",
        b"<?php $options = ['token' => '   ' . 'fixture-value'];",
        b'<?php $password = "" . "fixture-value";',
        b"<?php $password = '' /* public comment */ . 'fixture-value';",
        b"<?php $password = '' // public comment\n . 'fixture-value';",
        b"<?php $password = ''\n . 'fixture-value';",
        b"<?php $options = ['token' => '' /* public */\n . 'fixture-value'];",
        b"<?php $password = '' ?: 'fixture-value';",
        b"<?php $password = '' + $fixture;",
        b"<?php $password = '   ';",
    ],
)
def test_empty_or_whitespace_secret_literal_does_not_hide_expression(content: bytes) -> None:
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert scanner.feed(content[:split]) or scanner.feed(content[split:])
    assert _scan_in_chunks(content, 1)


@pytest.mark.parametrize("prefix", [b"<?php $password = ''", b"$password = ''"])
@pytest.mark.parametrize("tag", [b"<?", b"?> <?", b"<?="])
def test_empty_php_assignment_comment_cannot_restart_tag_parser(prefix: bytes, tag: bytes) -> None:
    content = prefix + b" /* " + tag + b" */\n . 'fixture-value';"
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert scanner.feed(content[:split]) or scanner.feed(content[split:])
    assert _scan_in_chunks(content, 1)


@pytest.mark.parametrize(
    "content",
    [
        b"<?php $password = ''; echo 'public';",
        b"<?php $password = '' /* public comment */; echo 'public';",
        b"<?php $password = '' /* <? */; echo 'public';",
        b"<?php $password = '' /* ?> <? */; echo 'public';",
        b"<?php $password = '' // public comment\n; echo 'public';",
        b"<?php $options = ['token' => '', 'label' => 'public'];",
        b"<?php $options = ['token' => '' /* public */];",
        b"<?php $password = '' ?>public content",
        b"<?php $password = '' ?>Don't panic <?php $token = '';",
        b"<?php $password = '' ?>password = ''\npublic content",
        b'public example: {"token": ""}',
        b"password = ''\npublic content",
    ],
)
def test_terminated_empty_secret_literal_remains_safe_at_every_split(content: bytes) -> None:
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert not scanner.feed(content[:split])
        assert not scanner.feed(content[split:])
    assert not _scan_in_chunks(content, 1)


@pytest.mark.parametrize("kind", ["assignment", "quoted-key"])
def test_long_empty_secret_expression_tail_retains_constant_state(kind: str) -> None:
    start = b"<?php $password = ''" if kind == "assignment" else b"<?php $options = ['token' => ''"
    scanner = _SecretContentScanner()
    assert not scanner.feed(start)
    for _ in range(1000):
        assert not scanner.feed(b" \t\n")
    assert scanner.feed(b". 'fixture-value';")
    assert len(scanner._credentials._bearers) <= 21
