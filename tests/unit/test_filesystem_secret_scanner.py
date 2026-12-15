from __future__ import annotations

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
from appcare.services.security import (
    SECRET_IDENTIFIER_CORE_WORDS,
    contains_credential_like,
    is_secret_key,
)

# Synthetic-only contract cases replace PHP grammar permutations.
_RAW_CREDENTIALS = (
    b"-----BEGIN " + b"PRIVATE KEY-----",
    b"AKIA" + b"A" * 16,
    b"ghp_" + b"a" * 24,
    b"github_pat_" + b"a" * 24,
    b"sk-" + b"a" * 24,
    b"sk_live_" + b"a" * 24,
    b"xoxb-" + b"a" * 24,
    b"fixtureheader.fixturepayload.fixturesignature",
    b"https://fixture:example@host.invalid/",
    b"Bearer " + b"a" * 20,
    b"password=fixture",
    b'const password /* public */ = "fixture";',
    b'const password // public\n = "fixture";',
    b'const password = /* public */ "fixture";',
    b'const password/**/= "fixture";',
    b'const password = // public\n "fixture";',
    b'const database_url /* public */ = "fixture";',
    "const password\ufeff/* public */\u00a0= 'fixture';".encode(),
    "const password\u00a0= 'fixture';".encode(),
    "const password\ufeff= 'fixture';".encode(),
    b'{"password":" fixture"}',
    b"database_url='mysql://fixture:example@host.invalid/db'",
)
_SIMPLE_PHP_SECRETS = (
    b"<?php $password = 'fixture';",
    b"<?php $cfg['password'] = 'fixture';",
    b"<?php $obj->service_password .= 'fixture';",
    b"<?php define('DB_PASSWORD', 'fixture');",
    b"<? define('DB_PASSWORD', 'fixture'); ?>",
    b"HTML ' <? /* public */ define('DB_PASSWORD', 'fixture'); ?> public",
    b"<?// public ?><? define('DB_PASSWORD', 'fixture'); ?>",
    b"<?php $cfg = ['password' => 'fixture'];",
    b"<?php $password /* <? ?> ' */ = 'fixture';",
    b"HTML ' http:// <?php $password = 'fixture'; ?> public",
    b"<?php // ' ?>HTML ' <?= $password = 'fixture'; ?>",
    b"<?php $password = '' . 'fixture';",
    b"<?php $password = '' ?? $value;",
)
_AMBIGUOUS_PHP = (
    b"<?php $f=$_GET['fn']; $names=$_GET['names']; array_map($f,$names,array('fixture'));",
    b"<?php $f=$_GET['fn']; array_map /* public */ ($f, array('fixture'));",
    b"<?php $f=$_GET['fn']; array_map // public\n ($f, array('fixture'));",
    b"<?php $cfg['pa' // public\n . 'ssword'] = 'fixture';",
    b"<?php return array(chr(112) . 'assword' => 'fixture');",
    b"<?php define(chr(68) . 'B_PASSWORD', 'fixture');",
    (
        b"<?php $keys = array(implode('', array(chr(68), chr(66)))); "
        b"$values = array('fixture'); array_map($_GET['fn'], $keys, $values);"
    ),
    b"<?php $cfg = ['pa'/**/.'ssword' => 'fixture'];",
    b"<?php $cfg['pa' . /* public */ 'ssword'] = 'fixture';",
    b"<?php $cfg['pa' . strtolower('SSWORD')] = 'fixture';",
    b"<?php $cfg[str_replace('-', '', 'pa-ssword')] = 'fixture';",
    b"<?php $key = 'pa'; $key .= 'ssword'; $cfg[/* public */ $key] = 'fixture';",
    b"<?php $key = 'pa'; $key .= 'ssword'; $cfg = ['public' => 'label', $key => 'fixture'];",
    b"<?php define('PUBLIC_NAME', 'base64_decode'); ob_start(PUBLIC_NAME);",
    (
        b"<?php define('PUBLIC_NAME', 'define'); "
        b"register_shutdown_function(PUBLIC_NAME, $name, $value);"
    ),
    b"<?php register_shutdown_function('define', 'DB_PASSWORD', 'fixture');",
    b"<?php array_udiff(['DB_PASSWORD'], ['fixture'], 'define');",
    b"<?php ob_start('base64_decode'); echo 'cGFzc3dvcmQ9Zml4dHVyZQ=='; ob_end_flush();",
    b"<?php $cfg[$key] = 'fixture';",
    b"<?php $cfg[$indices['public']] = 'fixture';",
    b"<?php $cfg = ['pass'.'word' => 'fixture'];",
    b"<?php $cfg = array(('password') => 'fixture');",
    b"<?php $cfg = array('pass'.'word' => 'fixture');",
    b"<?php $cfg = array(strtolower('PASSWORD') => 'fixture');",
    b"<?php return ARRAY((('password')) => 'fixture');",
    b"<?php return [('password') => 'fixture'];",
    b"<?php return ['pass'.'word' => 'fixture'];",
    b"<?php return [strtolower('PASSWORD') => 'fixture'];",
    b"<?php configure(['pass'.'word' => 'fixture']);",
    b"<?php return [get_key($cfg[$keys[$index]]) => 'fixture'];",
    b"<?php $cfg = array( /* public */ 'pa'.'ssword' => 'fixture');",
    b"<?php $cfg = array_combine(array('pass'.'word'), array('fixture'));",
    b"<?php configure(name: 'password', value: 'fixture');",
    b"<?php configure(value: 'fixture', name: 'password');",
    b"<?php $obj->configure(name: /* public */ 'password', value: 'fixture');",
    b"<?php App::configure(name: 'pa'.'ssword', value: 'fixture');",
    b"<?php configure(name: $key, value: 'fixture');",
    b"<?php configure(key: 'password', value: 'fixture');",
    b"<?php $cfg['pass'.'word'] = 'fixture';",
    b"<?php $obj->{$key} = 'fixture';",
    b"<?php ${'pass'.'word'} = 'fixture';",
    b"<?php [$cfg[$key]] = ['fixture'];",
    b"<?php foreach ($items as $cfg[$key]) {}",
    b"<?php foreach (['fixture'] as bucket()['pa'.'ssword']) {}",
    b"<?php foreach (['fixture'] as $obj->bucket()['pa'.'ssword']) {}",
    b"<?php foreach (['fixture'] as Box::bucket()['pa'.'ssword']) {}",
    b"<?php foreach (['fixture'] as (bucket())['pa'.'ssword']) {}",
    b"<?php foreach (['fixture'] as $key => bucket()['pa'.'ssword']) {}",
    b"<?php foreach ([[['public'], 'fixture']] as list(list($public), bucket()['pa'.'ssword'])) {}",
    (
        b"<?php function &bucket(){ global $cfg; return $cfg; } "
        b"foreach (['fixture'] as bucket()['pa'.'ssword']) {}"
    ),
    b"<?php foreach (get_items('as public') as $cfg[$indices['public']]) {}",
    b"<?php define($key, 'fixture');",
    b"<?php define(name:'password', value:'fixture');",
    b"<?php use function define as d; d($key, 'fixture');",
    b"<?php $f='define'; $f($key, 'fixture');",
    b"<?php ('base64_decode')('cGFzc3dvcmQ9Zml4dHVyZQ==');",
    b"<?php call_user_func('base64_decode', 'cGFzc3dvcmQ9Zml4dHVyZQ==');",
    b"<?php new ReflectionFunction('base64_decode');",
    b"<?php $x=base64_decode('cGFzc3dvcmQ9Zml4dHVyZQ==');",
    b"<?php $cfg['pa\\x73sword'] = 'fixture';",
    b"<?php eval($code);",
    b"<?php array_map('define', $names, $values);",
    b"<?php array_filter($items, 'base64_decode');",
    b"<?php array_map($callback, $items);",
    b"<?php array_walk($items, $callback);",
    b"<?php array_reduce($items, 'str'.'rev');",
    b"<?php foreach ($items as $password) {}",
    b"<?php foreach ($items as [$password, $public]) {}",
    b"<?php list($password, $public) = $items;",
    b"<?php use function App\\get_password as read_value;",
    b"<?php use function App\\{render_page, define as d};",
    b"<?php ReflectionFunction::export('define');",
    b"<?php $class::invoke($name, 'fixture');",
    b"<?php set_password('fixture');",
    b"<?php use function base64_decode as decode; decode($value);",
    b"<?php $x = <<<TXT\npublic\nTXT;",
    b"<?php #[A] $cfg[$key] = 'fixture';",
    b"<?php $label = '" + b"a" * 4097 + b"';",
)
_SAFE_CONTROLS: tuple[bytes, ...] = (
    b"public content",
    # Syntax validity alone is outside this content classifier.
    b"<?php $label = 'unterminated",
    b"<?php /* unterminated",
    b"<?php \\App\\Utilities\\render_page('public');",
    b"const public_name /* ordinary */ = 'label';",
    b"const items = [1, 2]; const total = 1 + 2; render('public');",
    b"const item = items[0]; const items = [1,2];",
    b"const item = items[0x10]; const ratio = 1 + 2;",
    b"const nested = [[1], [2]]; const total = 1 + 2;",
    b"config['public'] = 'label'; config[\"other\"] = 'label';",
    b"Reflect.set(config, 'public', 'label');",
    b"const greeting = 'hello' + 'world';",
    b"const buffer = 'public'; const status = 'Buffering';",
    b"const url = 'https://example.invalid/public';",
    b"const display = value.toString();",
    b"const display = value.toString(  );",
    b"const display = value['toString']();",
    b"const matched = /hello/.test(value);",
    b"const result = 'pass';",
    b"const noun = 'word';",
    b"const greeting = 'hello' /* ordinary comment */;",
    b"const mirror = Reflect; // ordinary reference",
    b"Reflect.get(config, 'public');",
    b"const {public: label} = config;",
    b"const data = {public:'label'}; // ordinary comment",
    b"config [ 'public' ] = 'label'; items [ 0 ] = 'label';",
    b"get_config()[0]; (config)['public']; config?.[0]; config /* note */ ['public'];",
    b"https://example.invalid/public",
    b"http://fixture:@host.invalid/",
    b"http://:example@host.invalid/",
    b"version=1.2.3",
    b"aaaaaaaa.bbbbbbb.cccccccc",
    b"Bearer " + b"a" * 19,
    b'<div class="task-card">public</div>',
    b'{"public_name":"label","password":"","version":"1.2.3"}',
    b"password == 'public'",
    b"password === 'public'",
    b"'token' => ''",
    b"<?php $public = 'label'; $count = 3;",
    b"<?php $cfg = ['public' => 'label'];",
    b"<?php $cfg = array('public' => 'label');",
    b"<?php return array('public' => 'label', 'count' => 3);",
    b"<?php $cfg = array();",
    b"<?php return array('ratio' => 1.5);",
    b"<?php $cfg = array('public' => -1, 'scale' => +1.5e2);",
    b"<?php return array(-1 => 'label', 1.5 => 'label');",
    b"<?php render_page('value: label, name: public');",
    b"<?php configure(name: 'public', value: 'name: public');",
    b"<?php render_page(\"array(('public'))\");",
    b"<?php configure(name: 'public', value: 'label');",
    b"<?php configure(value: 'label', name: 'public');",
    b"<?php configure(key: 'public', value: 'label');",
    "const public_name\u00a0= 'label';".encode(),
    "const public_name\ufeff= 'label';".encode(),
    b"<?php $cfg['public'] = 'label'; $cfg[123] = 'label';",
    b"<?php define('PUBLIC_NAME', 'label');",
    b"<?php define(strtolower('PUBLIC_NAME'), '');",
    b"<?php // ordinary ' comment\n $public = 'label';",
    b"<?php /* ordinary ' <? ?> */ $public = 'label';",
    b"HTML ' <?php $public = 'label'; ?> http://example.invalid/ <?= 'public'; ?>",
    b"<?php $public = 'https://example.invalid/';",
    b"<? define('PUBLIC_NAME', 'label'); ?>",
    b"<? namespace App; require_once __DIR__ . '/bootstrap.php'; render_page('public'); ?>",
    b"<?php namespace App; use App\\View; require_once 'bootstrap.php';",
    b"<?php $size = strlen('public'); render_page('public');",
    b"<?php $label = \\App\\render_page('public');",
    b"<?php function render_page() { return 'public'; } render_page();",
    b"<?xml version='1.0'?> <public>label</public>",
    b"<?php foreach ($items as $item) { echo $item; }",
    b"<?php foreach (get_items() as $item) { echo $item; }",
    b"<?php foreach ($items as &$item) { echo $item; }",
    b"<?php foreach ($items as list($public, $count)) { echo $public; }",
    b"<?php foreach (get_items() as $item) { render_page($item); }",
    b"<?php foreach (get_items($as, render_page()) as $item) {}",
    b"<?php foreach ($items as $item) { $as = render_page($item); }",
    b"<?php foreach ($items as $item) { $item->as('public'); }",
    b"<?php foreach ($items as $item) { Page::as('public'); }",
    b"<?php foreach ($items as $item) { render_page(as: format_label()); }",
    b"<?php foreach ($items as $key => list($public, $count)) { echo $public; }",
    b"<?php foreach (['as ) public'] as $item) { echo $item; }",
    b"<?php foreach ($items as $cfg['public(foo)']) {}",
    b"<?php list($public, $count) = ['label', 3];",
    b"<?php array_map('trim', $items);",
    b"<?php array_map(null, $items);",
    b"<?php array_filter($items); array_filter($items, 'is_numeric');",
    b"<?php array_walk($items, 'render_item'); array_walk_recursive($items, 'render_item');",
    b"<?php array_reduce($items, 'combine_values');",
    b"<?php usort($items, 'compare_values'); uasort($items, 'compare_values');",
    b"<?php uksort($items, 'compare_values');",
    b"<?php use function App\\render_page; render_page('public');",
    b"<?php use function App\\render_page as render; render('public');",
    b"<?php use function App\\{render_page, format_label};",
)

# These benign examples pass variables through calls. Without parsing they
# remain deliberately excluded; the other original safe controls stay included.
_AMBIGUOUS_SAFE_PHP = (
    b"<?php foreach ($items as list($public, $count)) { echo $public; }",
    b"<?php foreach (get_items() as $item) { render_page($item); }",
    b"<?php foreach (get_items($as, render_page()) as $item) {}",
    b"<?php foreach ($items as $item) { $as = render_page($item); }",
    b"<?php foreach ($items as $key => list($public, $count)) { echo $public; }",
    b"<?php list($public, $count) = ['label', 3];",
    b"<?php array_map('trim', $items);",
    b"<?php array_map(null, $items);",
    b"<?php array_filter($items); array_filter($items, 'is_numeric');",
    b"<?php array_walk($items, 'render_item'); array_walk_recursive($items, 'render_item');",
    b"<?php array_reduce($items, 'combine_values');",
    b"<?php usort($items, 'compare_values'); uasort($items, 'compare_values');",
    b"<?php uksort($items, 'compare_values');",
)
_SAFE_CONTROLS = tuple(content for content in _SAFE_CONTROLS if content not in _AMBIGUOUS_SAFE_PHP)
_EXECUTABLE_TAG_CONTROLS = tuple(
    content
    for content in _SAFE_CONTROLS
    if any(marker in content.lower() for marker in (b"<?php", b"<? ", b"<?="))
)
_SAFE_CONTROLS = tuple(
    content for content in _SAFE_CONTROLS if content not in _EXECUTABLE_TAG_CONTROLS
)

# These cases remain covered as deliberate omissions. Secret-named PHP is
# excluded even for empty values/comparisons; computed brackets are ambiguous
# without parsing read/write/binding contexts.
_CONSERVATIVE_PHP = (
    *_AMBIGUOUS_SAFE_PHP,
    *_EXECUTABLE_TAG_CONTROLS,
    b"<?php $password = ''; $token = \"\";",
    b"<?php $password == 'public'; $password !== 'public';",
    b"<?php if ($password === '') { echo 'public'; }",
    b"<?php echo $cfg[$key]; $cfg[$key] === $expected;",
    b"<?php foreach ($items as [$public, $count]) { render_page($public); }",
    b"<?php foreach ($items as $key => [$public, $count]) { render_page($public); }",
    b"<?php foreach ($items[$index] as $key => $item) { echo $item; }",
)

_COMPUTED_OTHER = (
    b"const m=new Map(); m.set(/secret/.exec('secret')[0],'fixture');",
    b"const m=new Map(); m.set(/api_key/.exec('api_key')[0],'fixture');",
    b"const m=new Map(); m.set('token'.match(/token/)[0],'fixture');",
    b"const r=/credential/; const extract=r['exec']; helper(extract('credential')[0]);",
    b"const m=new Map(); m.set(/secret/.source,'fixture');",
    b"const k=RegExp('secret').source; helper(k,'fixture');",
    b"const k=/secret/['source']; helper(k,'fixture');",
    b"const k=/secret/./* gap */source; helper(k,'fixture');",
    b"const m=new Map(); m.set((1717162949).toString(36),'fixture');",
    b"const t=(1717162949).toString; helper(t.call(1717162949,36),'fixture');",
    b"helper((1717162949)['toString'](36),'fixture');",
    b"helper(value.toString(radix),'fixture');",
    b"const m=new Map(); m.set(new URLSearchParams('k=%73%65%63%72%65%74').get('k'),'fixture');",
    b"const q=new URL('https://example.invalid/?k=%73%65%63%72%65%74'); "
    b"helper(q.searchParams.get('k'));",
    b"const parse=require('node:querystring').parse; helper(parse('k=%73%65%63%72%65%74'));",
    b"const decode=decodeURIComponent; helper(decode('%73%65%63%72%65%74'),'fixture');",
    b"const m=new Map(); m.set(Buffer.from('c2VjcmV0','base64').toString(),'fixture');",
    b"const decode=Buffer.from; helper(decode('c2VjcmV0','base64'),'fixture');",
    b"helper(new TextDecoder().decode(new Uint8Array([115,101,99,114,101,116])),'fixture');",
    b"const bytes=Uint8Array.from([115,101,99,114,101,116]); helper(bytes,'fixture');",
    b"const view=new DataView(new ArrayBuffer(8)); helper(view,'fixture');",
    rb"m.set('\x73ec'+'ret','fixture');",
    rb"m.set('\u0073ec'+'ret','fixture');",
    b"m.set(`sec`+`ret`,'fixture');",
    b"m.set('sec-ret'.replace('-', ''),'fixture');",
    b"m.set('sec'+String.fromCharCode(114,101,116),'fixture');",
    b"helper('sec-ret'.replace('-', ''),'fixture');",
    b"const k='sec-ret';" + b" let filler='neutral';" * 400 + b"helper(k.replace('-', ''));",
    b"const m=new Map(); m.set('sec'+'ret','fixture');",
    b"helper('api'+'key','fixture');",
    b"helper('to'+'ken','fixture');",
    b"helper('s'+'e'+'c'+'r'+'e'+'t','fixture');",
    b"const a='sec';" + b" let filler='neutral';" * 400 + b"const b='ret'; helper(a,b);",
    b"Reflect.set(config, 'pass'+'word', 'fixture');",
    b"Reflect.set(config, ['pass','word'].join(''), 'fixture');",
    b"const a='pass', b='word'; setValue(config, a+b, 'fixture');",
    b"const a='pass', b='word'; setValue(config, [a,b].join(''), 'fixture');",
    b"const writer = config.set; writer('pass'+'word','fixture');",
    b"config.set('pass'+'word','fixture');",
    b"new Map([['pass'+'word','fixture']]);",
    b"const a='pass';" + b" var n=1;" * 400 + b"const b='word'; helper(a,b,'fixture');",
    b"const {set} = Reflect; set(config, 'pass'+'word', 'fixture');",
    b"const {set: writer} = Reflect; writer(config, 'pass'+'word', 'fixture');",
    b"const {defineProperty} = Object; defineProperty(config, 'pass'+'word', {value:'fixture'});",
    b"const {defineProperty: write} = Object; write(config, 'pass'+'word', {value:'fixture'});",
    b"const {set} = /* gap */ Reflect; set(config, 'pass'+'word', 'fixture');",
    b"const {set} /* gap */ = Reflect; set(config, 'pass'+'word', 'fixture');",
    b"const {" + b"x" * 300 + b"} = Reflect;",
    b"Reflect.set(config, 'password', 'fixture');",
    b"Reflect.set(config, key, 'fixture');",
    b"Reflect /* gap */ . set(config, 'pass' + 'word', 'fixture');",
    b"Reflect" + b" /* gap */" * 200 + b".set(config, 'pass'+'word', 'fixture');",
    b"Object.defineProperty(config, 'pass'+'word', {value:'fixture'});",
    b"Object.defineProperty(config, 'pass' /* gap */ + 'word', {value:'fixture'});",
    b"Object.defineProperty(config, 'password', {value:'fixture'});",
    b"Reflect['set'](config, 'pass'+'word', 'fixture');",
    b"Object['defineProperty'](config, 'pass'+'word', {value:'fixture'});",
    b"get_config()[key] = 'fixture';",
    b"config?.[key] = 'fixture';",
    b"(config)[key] = 'fixture';",
    b"config /* note */ [key] = 'fixture';",
    b"config // ...\n [key] = 'fixture';",
    b"get_config() // ...\n [key] = 'fixture';",
    b"config?. // ...\n [key] = 'fixture';",
    b"config[null, key] = 'fixture';",
    b"config[a, key] = 'fixture';",
    "config[κ] = 'fixture';".encode(),
    "config[kκ] = 'fixture';".encode(),
    b"config[\\u006b] = 'fixture';",
    b"config[0 + key] = 'fixture';",
    b"config[0x10 - key] = 'fixture';",
    b"config[0, key] = 'fixture';",
    b"config[ // comment\n  key] = value;",
    b"config[// comment\r\n 'pass' + 'word'] = 'fixture';",
    b"config[123 // comment\n + key] = value;",
    b"config['pass'+'word']='fixture';",
    b"const k='pass'+'word'; config[k]='fixture';",
    b"config[lookup('public')]='fixture';",
    b"config[key /* public */] = 'fixture';",
    b"config['pass' /* public */ + 'word'] = 'fixture';",
    b"config['pa\\x73sword'] = 'fixture';",
    b"const cfg = { ['pass' + 'word']: 'fixture' };",
    b"const cfg = { ['pass' /* public */ + 'word']: 'fixture' };",
    b"// <?php\nconst cfg = { ['pass' + 'word']: 'fixture' };",
    b"const cfg = { [String.fromCharCode(112,97,115,115,119,111,114,100)]: 'fixture' };",
    b"// <?php\nconst cfg = { [String.fromCharCode(112)]: 'fixture' };",
    b"const cfg = { [array('public')]: 'fixture' };",
    b"const cfg = { public:1, [keys[index]]: 'fixture' };",
)

_UNKNOWN_PATH_EXECUTABLES = (
    (
        "bin/launcher",
        b"#!/usr/bin/env node\nReflect.set(config, 'pass'+'word', 'fixture');",
    ),
    (
        "pages/home.custom",
        b"<script>Reflect.set(config, 'pass'+'word', 'fixture');</script>",
    ),
    (
        "pages/home.html.txt",
        b"<ScRiPt >Reflect.set(config, 'pass'+'word', 'fixture');</ScRiPt>",
    ),
    ("pages/handler.custom", b"<img onerror=\"render('fixture')\">"),
    ("pages/link.custom", b"<a href='javascript:render()'>public</a>"),
    ("pages/template.custom", b"<% render('fixture') %>"),
    ("pages/server.custom", b"<?php echo 'public'; ?>"),
)


def _scan_in_chunks(content: bytes, chunk_size: int = 257) -> bool:
    scanner = _SecretContentScanner()
    for offset in range(0, len(content), chunk_size):
        if scanner.feed(content[offset : offset + chunk_size]):
            return True
    return scanner.finish()


@pytest.mark.parametrize(
    "content",
    (
        *_RAW_CREDENTIALS,
        *_SIMPLE_PHP_SECRETS,
        *_AMBIGUOUS_PHP,
        *_CONSERVATIVE_PHP,
        *_COMPUTED_OTHER,
        *(payload for _, payload in _UNKNOWN_PATH_EXECUTABLES),
    ),
)
def test_secret_or_unsupported_source_excludes_at_chunk_boundaries(content: bytes) -> None:
    chunk_sizes = (1, 7, 257, 65536) if len(content) <= 300 else (4093,)
    for chunk_size in chunk_sizes:
        assert _scan_in_chunks(content, chunk_size)
    if len(content) <= 300:
        for split in range(len(content) + 1):
            scanner = _SecretContentScanner()
            assert (
                scanner.feed(content[:split]) or scanner.feed(content[split:]) or scanner.finish()
            )


@pytest.mark.parametrize("content", _SAFE_CONTROLS)
def test_safe_controls_remain_includable_at_every_split(content: bytes) -> None:
    for split in range(len(content) + 1):
        scanner = _SecretContentScanner()
        assert not scanner.feed(content[:split])
        assert not scanner.feed(content[split:])
        assert not scanner.finish()


@pytest.mark.parametrize(
    "name", [b"pass", b"password", b"authorization", b"cookie", b"service_password", b"token_count"]
)
def test_named_data_uses_shared_redaction_vocabulary(name: bytes) -> None:
    assert is_secret_key(name.decode())
    for content in (name + b"=fixture", b'"' + name + b'":"fixture"'):
        assert _scan_in_chunks(content, 1)


@pytest.mark.parametrize(
    "name",
    [
        b"secret",
        b"token",
        b"api_key",
        b"credential",
        b"authorization",
        b"private_key",
        b"private_token",
        b"access_key",
        b"access_token",
        b"refresh_key",
        b"refresh_token",
        b"session_key",
        b"session_token",
    ],
)
def test_all_literal_splits_of_shared_credential_names_are_excluded(name: bytes) -> None:
    assert name in SECRET_IDENTIFIER_CORE_WORDS
    for index in range(1, len(name)):
        content = b"helper('" + name[:index] + b"'+'" + name[index:] + b"','fixture');"
        assert _scan_in_chunks(content, 1)


@pytest.mark.parametrize("text", ["Bearer\u00a0" + "a" * 20, "\u017fk-" + "a" * 8])
def test_shared_unicode_credential_language_is_preserved(text: str) -> None:
    assert contains_credential_like(text)
    assert _scan_in_chunks(text.encode(), 1)


@pytest.mark.parametrize("token", [b"ghp_" + b"a" * 24, b"sk-" + b"a" * 24])
def test_mirror_and_filesystem_share_provider_exclusion(token: bytes) -> None:
    assert _looks_secret(token)
    assert _scan_in_chunks(token, 1)


@pytest.mark.parametrize(
    "content",
    [
        b"http://" + b"u" * 10000 + b":" + b"p" * 10000 + b"@host.invalid",
        b"a" * 10000 + b"." + b"b" * 10000 + b"." + b"c" * 8,
        b"Bearer" + b" \t\n" * 10000 + b"a" * 20,
        b"-----BEGIN " + b"PUBLIC " * 1000 + b"PRIVATE KEY-----",
        b"password" + b" " * 100000 + b"=fixture",
        b"password" + b"x" * 10000 + b"=fixture",
        b"<?php $password /*" + b" public " * 10000 + b"*/ = 'fixture';",
    ],
    ids=["url", "jwt", "bearer", "pem", "whitespace", "identifier", "comment"],
)
def test_unbounded_raw_candidates_and_php_gaps_cannot_escape_overlap(content: bytes) -> None:
    assert _scan_in_chunks(content, 4093)


@pytest.mark.parametrize("risk", [b"DB_PASSWORD", b"'base64_decode'", b"define($key, 'fixture')"])
@pytest.mark.parametrize("tag_first", [True, False])
def test_php_tag_and_risk_survive_distant_orderings(risk: bytes, tag_first: bool) -> None:
    gap = b" public " * 10000
    payload = b"<?php " + gap + risk if tag_first else risk + gap + b"<?php"
    scanner = _SecretContentScanner()
    detected = False
    for offset in range(0, len(payload), 4093):
        detected = scanner.feed(payload[offset : offset + 4093]) or detected
        _assert_bounded_scanner_state(scanner)
    assert detected or scanner.finish()


def test_generic_comment_gap_cannot_escape_fixed_window() -> None:
    assert _scan_in_chunks(b"const password /*" + b" public " * 10000 + b"*/ = 'fixture';", 4093)


def test_computed_key_risk_survives_long_comment_and_split_chunks() -> None:
    for prefix in (b"const cfg = { ", b"const cfg = { public: 1, "):
        payload = prefix + b"['pass' /*" + b" public " * 10000 + b"*/ + 'word']: 'fixture' };"
        scanner = _SecretContentScanner()
        detected = False
        for offset in range(0, len(payload), 4093):
            detected = scanner.feed(payload[offset : offset + 4093]) or detected
            _assert_bounded_scanner_state(scanner)
        assert detected or scanner.finish()


@pytest.mark.parametrize("prefix", [b"config['pass' /*", b"config[key /*", b"config['pass' + '"])
def test_computed_member_long_gaps_are_excluded_with_bounded_state(prefix: bytes) -> None:
    payload = prefix + b" public " * 10000 + b"*/ + 'word'] = 'fixture';"
    scanner = _SecretContentScanner()
    detected = False
    for offset in range(0, len(payload), 4093):
        detected = scanner.feed(payload[offset : offset + 4093]) or detected
        _assert_bounded_scanner_state(scanner)
    assert detected or scanner.finish()


def test_computed_member_long_line_comment_is_excluded_with_bounded_state() -> None:
    payload = b"config[ //" + b" public " * 10000 + b"\n key] = 'fixture';"
    scanner = _SecretContentScanner()
    detected = False
    for offset in range(0, len(payload), 4093):
        detected = scanner.feed(payload[offset : offset + 4093]) or detected
        _assert_bounded_scanner_state(scanner)
    assert detected or scanner.finish()


@pytest.mark.parametrize("opening, closing", [(b"/*", b"*/"), (b"//", b"\n")])
def test_computed_receiver_long_comment_gap_is_excluded_with_bounded_state(
    opening: bytes, closing: bytes
) -> None:
    payload = b"config " + opening + b" . " * 10000 + closing + b" [key] = 'fixture';"
    scanner = _SecretContentScanner()
    detected = False
    for offset in range(0, len(payload), 4093):
        detected = scanner.feed(payload[offset : offset + 4093]) or detected
        _assert_bounded_scanner_state(scanner)
    assert detected or scanner.finish()


@pytest.mark.parametrize(
    "gap",
    [
        "\u00a0",
        "\u1680",
        "\u2000",
        "\u200a",
        "\u2028",
        "\u2029",
        "\u202f",
        "\u205f",
        "\u3000",
        "\ufeff",
    ],
)
def test_unicode_named_assignment_gaps_exclude_at_every_byte_split(gap: str) -> None:
    payload = ("const password" + gap + "= 'fixture';").encode()
    for split in range(len(payload) + 1):
        scanner = _SecretContentScanner()
        assert scanner.feed(payload[:split]) or scanner.feed(payload[split:]) or scanner.finish()


@pytest.mark.parametrize("gap", ["\u00a0", "\ufeff"])
def test_long_unicode_whitespace_gap_cannot_escape_fixed_tail(gap: str) -> None:
    scanner = _SecretContentScanner()
    payload = ("const password" + gap * 10000 + "= 'fixture';").encode()
    detected = False
    for offset in range(0, len(payload), 4093):
        detected = scanner.feed(payload[offset : offset + 4093]) or detected
        _assert_bounded_scanner_state(scanner)
    assert detected or scanner.finish()


@pytest.mark.parametrize("operator", [b"=", b".=", b"??=", b"/=", b"**=", b"<<="])
def test_secret_write_operators_exclude_nonempty_values(operator: bytes) -> None:
    assert _scan_in_chunks(b"<?php $password " + operator + b" 'fixture';", 1)


def _assert_bounded_scanner_state(scanner: _SecretContentScanner) -> None:
    assert len(scanner._raw_tail) <= filesystem._SCAN_WINDOW_BYTES
    assert len(scanner._raw_decoder.getstate()[0]) <= 3
    assert isinstance(scanner._php, bool)
    assert isinstance(scanner._php_risk, bool)
    assert isinstance(scanner._detected, bool)
    assert len(scanner._literal_prefixes) <= filesystem._MAX_LITERAL_PREFIXES
    assert scanner._literal_prefixes <= filesystem._SECRET_FRAGMENT_PREFIXES
    assert len(scanner._credentials._decoder.getstate()[0]) <= 3
    assert len(scanner._credentials._prefix) <= 12
    assert len(scanner._credentials._url) <= 4
    assert len(scanner._credentials._tokens) <= 32
    assert len(scanner._credentials._bearers) <= 21
    assert len(scanner._credentials._pem) <= 16


def test_state_storage_has_fixed_bounds_for_long_safe_source() -> None:
    scanner = _SecretContentScanner()
    for content in (b"public " * 10000, b"<?xml $public /*" + b" ordinary " * 100000):
        for offset in range(0, len(content), 4093):
            assert not scanner.feed(content[offset : offset + 4093])
            _assert_bounded_scanner_state(scanner)
    assert not scanner.feed(b"*/ = 'label';")
    _assert_bounded_scanner_state(scanner)
    assert not scanner.finish()


def test_pending_bearer_and_pem_states_remain_bounded() -> None:
    for prefix, gap in ((b"Bearer ", b" \t\n"), (b"-----BEGIN ", b"PUBLIC ")):
        scanner = _SecretContentScanner()
        content = prefix + gap * 1000
        for offset in range(0, len(content), 4093):
            assert not scanner.feed(content[offset : offset + 4093])
            _assert_bounded_scanner_state(scanner)
        assert not scanner.finish()


def test_finalization_checks_pending_php_risk_before_release() -> None:
    scanner = _SecretContentScanner()
    assert not scanner.feed(b"<?xml register_shutdown_function('define', $names);")
    assert scanner.finish()
    assert scanner.feed(b"public")


def test_incomplete_utf8_value_is_checked_during_finalization() -> None:
    scanner = _SecretContentScanner()
    assert not scanner.feed(b"password=\xe2")
    assert scanner.finish()
    assert not _scan_in_chunks(b"public data \xe2", 1)


def test_secret_paths_preserve_existing_classification() -> None:
    for name in (".env", "nested/.env.production", "private/secrets/value.txt", "nested/.ssh/key"):
        assert _is_secret_path(name)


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
    source._policy = None
    source._policy_bound = None
    source._policy_identity = None
    source._fixture_policy = False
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
    # This harness isolates raw-content scanning; policy admission is covered
    # separately by policy/source tests.
    monkeypatch.setattr(source, "_policy_classification_for", lambda path: "DURABLE_APPLICATION")
    monkeypatch.setattr(source, "_policy_permits", lambda path: True)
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
    memory.replace_on_rewind = b"password=fixture".ljust(70000, b"B")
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
    memory.content = memory.content[:65536] + b"password=fixture".ljust(65536, b"B")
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
    payload = b"A" * 65536 + b" password" + b" " * 9000 + b"=fixture"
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
    payload = b'<appSettings><add key="password" value="fixture" /></appSettings>'
    source, target, entry, memory = _memory_source(
        monkeypatch, payload, relative_path="example.xml"
    )
    monkeypatch.setattr(source, "_policy_permits", lambda path: False)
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
    (
        *_RAW_CREDENTIALS,
        *_SIMPLE_PHP_SECRETS,
        *_AMBIGUOUS_PHP,
        *_CONSERVATIVE_PHP,
        *_COMPUTED_OTHER,
    ),
)
def test_exclusions_release_no_bytes_in_any_source_path(
    monkeypatch: pytest.MonkeyPatch, operation: str, payload: bytes
) -> None:
    source, target, entry, memory = _memory_source(monkeypatch, payload, relative_path="public.txt")
    if operation == "capture":
        source.root = Path("/fixture")
        source._root_identity = (1, 1)
        capture = source.capture(target)
        assert capture.entries[0].classification is filesystem.FilesystemEntryClass.SECRET_EXCLUDED
        assert capture.entries[0].sha256 is None
    elif operation == "snapshot":
        with pytest.raises(filesystem.FilesystemSourceError, match="no safe files"):
            source.snapshot(target)
    elif operation == "read":
        with pytest.raises(filesystem.FilesystemSourceError, match="excluded secret"):
            source.read_file(target, entry)
    else:
        emitted: list[bytes] = []
        with pytest.raises(filesystem.FilesystemSourceError, match="excluded secret"):
            for chunk in source.iter_file_chunks(target, entry):
                emitted.append(chunk)
        assert emitted == []
    assert memory.closed


@pytest.mark.parametrize("relative_path,payload", _UNKNOWN_PATH_EXECUTABLES)
@pytest.mark.parametrize("operation", ["read", "stream", "snapshot", "capture"])
def test_unknown_path_executable_content_releases_no_bytes(
    monkeypatch: pytest.MonkeyPatch, relative_path: str, payload: bytes, operation: str
) -> None:
    source, target, entry, memory = _memory_source(
        monkeypatch, payload, relative_path=relative_path
    )
    if operation == "capture":
        source.root = Path("/fixture")
        source._root_identity = (1, 1)
        captured = source.capture(target)
        assert captured.entries[0].classification is filesystem.FilesystemEntryClass.SECRET_EXCLUDED
        assert captured.entries[0].sha256 is None
    elif operation == "snapshot":
        with pytest.raises(filesystem.FilesystemSourceError, match="no safe files"):
            source.snapshot(target)
    elif operation == "read":
        with pytest.raises(filesystem.FilesystemSourceError, match="excluded secret"):
            source.read_file(target, entry)
    else:
        emitted: list[bytes] = []
        with pytest.raises(filesystem.FilesystemSourceError, match="excluded secret"):
            for chunk in source.iter_file_chunks(target, entry):
                emitted.append(chunk)
        assert emitted == []
    assert memory.closed


def _assert_metadata_only_source(
    monkeypatch: pytest.MonkeyPatch, suffix: str, operation: str, payload: bytes
) -> None:
    source, target, entry, memory = _memory_source(
        monkeypatch, payload, relative_path="public" + suffix
    )
    monkeypatch.setattr(source, "_policy_permits", lambda path: False)
    metadata_entry = source._classify_metadata(entry.relative_path, os.fstat(102))
    assert metadata_entry.classification is filesystem.FilesystemEntryClass.CONFIG_METADATA_ONLY
    monkeypatch.setattr(source, "iter_entries", lambda target: iter([metadata_entry]))
    source.root = Path("/fixture")
    source._root_identity = (1, 1)

    def reject_open(*args: object) -> int:
        raise AssertionError("metadata-only source must not open content")

    monkeypatch.setattr(filesystem, "_open_relative_regular_file", reject_open)

    if operation == "read":
        with pytest.raises(filesystem.FilesystemSourceError, match="not readable"):
            source.read_file(target, metadata_entry)
    elif operation == "stream":
        with pytest.raises(filesystem.FilesystemSourceError, match="not readable"):
            tuple(source.iter_file_chunks(target, metadata_entry))
    elif operation == "snapshot":
        with pytest.raises(filesystem.FilesystemSourceError, match="no safe files"):
            source.snapshot(target)
    else:
        capture = source.capture(target)
        assert capture.entries == (metadata_entry,)
        assert capture.entries[0].sha256 is None
    assert memory.position == 0

    # A forged safe classification must not bypass the path policy in any
    # entry point, including those that normally skip metadata-only entries.
    monkeypatch.setattr(source, "iter_entries", lambda target: iter([entry]))
    with pytest.raises(filesystem.FilesystemSourceError, match="not readable"):
        if operation == "read":
            source.read_file(target, entry)
        elif operation == "stream":
            tuple(source.iter_file_chunks(target, entry))
        elif operation == "snapshot":
            source.snapshot(target)
        else:
            source.capture(target)
    assert memory.position == 0


@pytest.mark.parametrize("suffix", [".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".JS"])
@pytest.mark.parametrize("operation", ["read", "stream", "snapshot", "capture"])
@pytest.mark.parametrize(
    "payload",
    [
        b"/x/['pass'+'word']='fixture';",
        b"Reflect.set(config, 'pass'+'word', 'fixture');",
        b"Object.assign(config, Object.fromEntries([['pass'+'word','fixture']]));",
        b"Reflect.set(config, 'password', 'fixture');",
        b"Object.assign(config, Object.fromEntries([['password','fixture']]));",
        b"const public_message = 'hello';",
    ],
)
def test_executable_javascript_and_typescript_are_metadata_only(
    monkeypatch: pytest.MonkeyPatch, suffix: str, operation: str, payload: bytes
) -> None:
    _assert_metadata_only_source(monkeypatch, suffix, operation, payload)


@pytest.mark.parametrize("suffix", [".html", ".php"])
@pytest.mark.parametrize("operation", ["read", "stream", "snapshot", "capture"])
@pytest.mark.parametrize(
    "payload",
    [
        b"<script>Reflect.set(config, 'pass'+'word', 'fixture');</script>",
        b"<img onerror=\"Reflect.set(config,'pass'+'word','fixture')\">",
        b"<p>public content</p>",
    ],
)
def test_markup_and_php_are_metadata_only(
    monkeypatch: pytest.MonkeyPatch, suffix: str, operation: str, payload: bytes
) -> None:
    _assert_metadata_only_source(monkeypatch, suffix, operation, payload)


@pytest.mark.parametrize(
    "suffix",
    [
        ".mts",
        ".cts",
        ".html",
        ".htm",
        ".shtml",
        ".shtm",
        ".xhtml",
        ".xht",
        ".mhtml",
        ".mht",
        ".svgz",
        ".svg",
        ".vue",
        ".svelte",
        ".astro",
        ".mdx",
        ".map",
        ".php3",
        ".php",
        ".php4",
        ".php5",
        ".php6",
        ".php7",
        ".php8",
        ".phtml",
        ".pht",
        ".phps",
        ".phar",
        ".inc",
        ".tpl",
        ".twig",
        ".hbs",
        ".handlebars",
        ".mustache",
        ".ejs",
        ".pug",
        ".jade",
        ".njk",
        ".erb",
        ".liquid",
        ".jsp",
        ".asp",
        ".aspx",
        ".cshtml",
        ".jinja",
        ".jinja2",
        ".j2",
    ],
)
def test_additional_script_capable_paths_are_metadata_only(suffix: str) -> None:
    assert filesystem._is_config_path("index" + suffix)
    assert filesystem._is_config_path("index" + suffix.upper())


@pytest.mark.parametrize(
    "payload",
    (
        _SIMPLE_PHP_SECRETS[0],
        b"<?php $cfg[$key] = 'fixture';",
        b"<?php ob_start('base64_decode');",
        *(payload for _, payload in _UNKNOWN_PATH_EXECUTABLES),
    ),
)
def test_late_secret_or_ambiguous_source_is_checked_before_first_stream_byte(
    monkeypatch: pytest.MonkeyPatch, payload: bytes
) -> None:
    source, target, entry, memory = _memory_source(monkeypatch, b"public " * 10000 + payload)
    emitted: list[bytes] = []
    with pytest.raises(filesystem.FilesystemSourceError, match="excluded secret"):
        for chunk in source.iter_file_chunks(target, entry):
            emitted.append(chunk)
    assert emitted == []
    assert memory.closed


@pytest.mark.parametrize("payload", _SAFE_CONTROLS)
def test_safe_controls_pass_real_stream_preflight(
    monkeypatch: pytest.MonkeyPatch, payload: bytes
) -> None:
    source, target, entry, memory = _memory_source(monkeypatch, payload)
    memory.short_read = 1
    assert b"".join(source.iter_file_chunks(target, entry)) == payload
    assert memory.closed
