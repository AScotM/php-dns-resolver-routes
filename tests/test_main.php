<?php
// SPDX-License-Identifier: GPL-3.0-only
declare(strict_types=1);

require dirname(__DIR__) . '/main.php';

$passed = 0;
$failed = 0;

function test(string $name, callable $body): void
{
    global $passed, $failed;
    try {
        $body();
        $passed++;
        echo "PASS: {$name}\n";
    } catch (Throwable $e) {
        $failed++;
        fwrite(STDERR, "FAIL: {$name}: {$e->getMessage()}\n");
    }
}

function same(mixed $actual, mixed $expected): void
{
    if ($actual !== $expected) {
        throw new RuntimeException('Expected ' . var_export($expected, true) . ', got ' . var_export($actual, true));
    }
}

function rejects(callable $body, string $contains): void
{
    try {
        $body();
    } catch (Throwable $e) {
        if (str_contains($e->getMessage(), $contains)) {
            return;
        }
        throw new RuntimeException('Unexpected exception: ' . $e->getMessage());
    }
    throw new RuntimeException('Expected exception: ' . $contains);
}

// Tests exercise the actual private wire parser with deterministic packets.
// No network or external DNS service is used.
function callMethod(DNSResolver $resolver, string $method, mixed ...$args): mixed
{
    $reflection = new ReflectionMethod($resolver, $method);
    return $reflection->invoke($resolver, ...$args);
}

function nameWire(string $name): string
{
    if ($name === '.') {
        return "\x00";
    }
    $wire = '';
    foreach (explode('.', $name) as $label) {
        $wire .= chr(strlen($label)) . $label;
    }
    return $wire . "\x00";
}

function rr(string $owner, int $type, string $data, int $ttl = 60): string
{
    return nameWire($owner) . pack('nnNn', $type, 1, $ttl, strlen($data)) . $data;
}

function packet(string $question, int $type, array $answers = [], int $flags = 0x8180): string
{
    return pack('n6', 12345, $flags, 1, count($answers), 0, 0)
        . nameWire($question) . pack('n2', $type, 1) . implode('', $answers);
}

function parse(DNSResolver $resolver, string $wire, int $type = 1, string $name = 'example.test'): array
{
    return callMethod($resolver, 'parseResponse', $wire, 12345, $name, $type);
}

$resolver = new DNSResolver(dnsServers: [['127.0.0.1', 53]]);

test('Named and numeric record types', function (): void {
    same(DNSRecordType::getTypeFromName('type65'), 65);
    same(DNSRecordType::getTypeFromName('257'), 257);
    same(DNSRecordType::getTypeFromName('0'), null);
});
test('SRV and DMARC names accepted', function () use ($resolver): void {
    same(callMethod($resolver, 'isValidDomain', '_sip._tcp.example.test'), true);
    same(callMethod($resolver, 'isValidDomain', '_dmarc.example.test'), true);
});
test('Malformed and oversized labels rejected', function () use ($resolver): void {
    same(callMethod($resolver, 'isValidDomain', 'bad..test'), false);
    same(callMethod($resolver, 'isValidDomain', str_repeat('x', 64) . '.test'), false);
});
test('IPv4 and IPv6 server validation', function (): void {
    same(validateServerString('127.0.0.1:5353'), ['127.0.0.1', 5353]);
    same(validateServerString('[::1]:5353'), ['::1', 5353]);
    same(validateServerString('::1'), ['::1', 53]);
});
test('Malformed port rejected', function (): void {
    rejects(fn() => validateServerString('127.0.0.1:53foo'), 'Invalid port');
});
test('Read resolv.conf with duplicate and invalid entries', function (): void {
    $file = tempnam(sys_get_temp_dir(), 'dns-test-');
    try {
        file_put_contents($file, "# fixture\nnameserver 127.0.0.53\nnameserver ::1 # comment\nnameserver 127.0.0.53\nnameserver invalid\n");
        same(DNSResolver::systemDnsServers($file), [['127.0.0.53', 53], ['::1', 53]]);
    } finally {
        unlink($file);
    }
});
test('Parse A and compressed record owner', function () use ($resolver): void {
    $data = inet_pton('192.0.2.10');
    $answer = "\xc0\x0c" . pack('nnNn', 1, 1, 60, 4) . $data;
    $records = parse($resolver, packet('example.test', 1, [$answer]));
    same($records[0]->name, 'example.test');
    same($records[0]->data, '192.0.2.10');
});
test('Parse AAAA', function () use ($resolver): void {
    $records = parse($resolver, packet('example.test', 28, [rr('example.test', 28, inet_pton('2001:db8::1'))]), 28);
    same($records[0]->data, '2001:db8::1');
});
test('Reject short A RDATA', function () use ($resolver): void {
    rejects(fn() => parse($resolver, packet('example.test', 1, [rr('example.test', 1, "\x01")])), 'Invalid A record length');
});
test('Reject mismatched transaction', function () use ($resolver): void {
    $wire = packet('example.test', 1);
    rejects(fn() => callMethod($resolver, 'parseResponse', $wire, 111, 'example.test', 1), 'Transaction ID mismatch');
});
test('Validate question before NXDOMAIN', function () use ($resolver): void {
    rejects(fn() => parse($resolver, packet('wrong.test', 1, [], 0x8183)), 'question name mismatch');
    rejects(fn() => parse($resolver, packet('example.test', 1, [], 0x8183)), 'NXDOMAIN');
});
test('Truncated response triggers TCP fallback path', function () use ($resolver): void {
    rejects(fn() => parse($resolver, packet('example.test', 1, [], 0x8380)), 'truncated');
});
test('Reject unexpected opcode', function () use ($resolver): void {
    rejects(fn() => parse($resolver, packet('example.test', 1, [], 0x8980)), 'opcode');
});
test('Reject trailing packet bytes', function () use ($resolver): void {
    rejects(fn() => parse($resolver, packet('example.test', 1) . "\x00"), 'Trailing bytes');
});
test('Decode DS', function () use ($resolver): void {
    $wire = packet('example.test', 43, [rr('example.test', 43, pack('nCC', 1234, 8, 2) . str_repeat("\xab", 32))]);
    $record = parse($resolver, $wire, 43)[0];
    same($record->data['key_tag'], 1234);
    same($record->data['digest'], str_repeat('ab', 32));
});
test('Decode DNSKEY', function () use ($resolver): void {
    $wire = packet('example.test', 48, [rr('example.test', 48, pack('nCC', 257, 3, 8) . 'key')]);
    same(parse($resolver, $wire, 48)[0]->data['public_key'], base64_encode('key'));
});
test('Decode RRSIG', function () use ($resolver): void {
    $data = pack('nCCNNNn', 1, 8, 2, 60, 2000000000, 1900000000, 1234) . nameWire('example.test') . 'sig';
    $record = parse($resolver, packet('example.test', 46, [rr('example.test', 46, $data)]), 46)[0];
    same($record->data['signer'], 'example.test');
    same($record->data['signature'], base64_encode('sig'));
});
test('Decode NSEC bitmap', function () use ($resolver): void {
    $data = nameWire('next.test') . "\x00\x01\x40";
    same(parse($resolver, packet('example.test', 47, [rr('example.test', 47, $data)]), 47)[0]->data['types'], ['A']);
});
test('Decode HTTPS service binding', function () use ($resolver): void {
    $data = pack('n', 1) . nameWire('.') . pack('nnn', 3, 2, 443);
    $record = parse($resolver, packet('example.test', 65, [rr('example.test', 65, $data)]), 65)[0];
    same($record->data['priority'], 1);
    same($record->data['parameters'], [['key' => 3, 'value_hex' => '01bb']]);
});
test('Reject malformed HTTPS parameter length', function () use ($resolver): void {
    $data = pack('n', 1) . nameWire('.') . pack('nn', 3, 10) . "\x01";
    rejects(fn() => parse($resolver, packet('example.test', 65, [rr('example.test', 65, $data)]), 65), 'Invalid service parameter');
});
test('Decode CAA', function () use ($resolver): void {
    $data = "\x00\x05issueca.example";
    $record = parse($resolver, packet('example.test', 257, [rr('example.test', 257, $data)]), 257)[0];
    same($record->data['value'], 'ca.example');
});
test('CNAME chain excludes unrelated owner', function () use ($resolver): void {
    $records = [
        new DNSRecord('unrelated.test', 1, 60, '192.0.2.99'),
        new DNSRecord('example.test', 5, 60, 'alias.test'),
        new DNSRecord('alias.test', 1, 60, '192.0.2.1'),
    ];
    [$result, $next] = callMethod($resolver, 'selectAnswers', $records, 'example.test', 1, true, ['example.test' => true], 0);
    same(count($result), 2);
    same($result[1]->data, '192.0.2.1');
    same($next, null);
});
test('Unresolved alias requests terminal target', function () use ($resolver): void {
    $records = [new DNSRecord('example.test', 5, 60, 'alias.test')];
    [$result, $next, $visited] = callMethod($resolver, 'selectAnswers', $records, 'example.test', 1, true, ['example.test' => true], 0);
    same(count($result), 1);
    same($next, 'alias.test');
    same($visited, ['example.test' => true]);
});
test('CNAME loop rejected', function () use ($resolver): void {
    $records = [new DNSRecord('example.test', 5, 60, 'alias.test'), new DNSRecord('alias.test', 5, 60, 'example.test')];
    rejects(fn() => callMethod($resolver, 'selectAnswers', $records, 'example.test', 1, true, ['example.test' => true], 0), 'CNAME loop');
});
test('Cache separates CNAME modes', function () use ($resolver): void {
    $server = ['127.0.0.1', 53];
    $a = callMethod($resolver, 'getCacheKey', 'example.test', 1, $server, false, true);
    $b = callMethod($resolver, 'getCacheKey', 'example.test', 1, $server, false, false);
    same($a === $b, false);
});
test('Re-caching cannot reset TTL', function (): void {
    $cache = new DNSCache();
    $record = new DNSRecord('example.test', 1, 60, '192.0.2.1', cacheTime: microtime(true) - 30);
    $cache->put('entry', [$record]);
    $copy = $cache->get('entry')[0];
    same($copy->cacheTime, $record->cacheTime);
    same($copy->getRemainingTTL() <= 30, true);
});
test('Expired and zero TTL never cached', function (): void {
    $cache = new DNSCache();
    $cache->put('expired', [new DNSRecord('example.test', 1, 1, '192.0.2.1', cacheTime: microtime(true) - 10)]);
    $cache->put('zero', [new DNSRecord('example.test', 1, 0, '192.0.2.1')]);
    same($cache->size(), 0);
});
test('Cached record mutation isolated', function (): void {
    $cache = new DNSCache();
    $record = new DNSRecord('example.test', 1, 60, '192.0.2.1');
    $cache->put('entry', [$record]);
    $record->data = 'changed';
    $copy = $cache->get('entry')[0];
    $copy->data = 'changed again';
    same($cache->get('entry')[0]->data, '192.0.2.1');
});
test('Oversized answer not partially cached', function (): void {
    $cache = new DNSCache();
    $cache->put('large', array_fill(0, 101, new DNSRecord('example.test', 1, 60, '192.0.2.1')));
    same($cache->get('large'), null);
});
test('Terminal escape bytes rendered harmlessly', function (): void {
    same(terminalSafe("test\x1b[31m"), 'test\\x1B[31m');
});

echo "\n{$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
