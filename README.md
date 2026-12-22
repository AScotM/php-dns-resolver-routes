# PHP DNS Resolver

A standalone, dependency-light DNS diagnostic utility for Linux. It builds DNS
queries and decodes replies directly, rather than wrapping `dig`, `host`, or
`nslookup`. The resolver is intended for interactive diagnostics and for
scripts that consume JSON.

Version: **2.0.0**  
License: GNU GPL v3 (see LICENSE).

## Features

- Native DNS packet generation and parsing, IPv4/IPv6 transport.
- UDP queries with automatic TCP fallback on a truncated response.
- Uses the host's `/etc/resolv.conf` nameservers unless a server is selected.
- Supports A, AAAA, NS, CNAME, DNAME, PTR, MX, TXT, SOA, SRV, CAA, DS,
  DNSKEY, RRSIG, NSEC, SVCB, HTTPS, ANY and numeric type codes.
- Owner-aware CNAME traversal with loop detection and a depth limit.
- In-memory positive-response caching with TTL aging and bounded storage.
- JSON output, diagnostics, retry handling, and resolver statistics.
- No shell execution or third-party PHP libraries.

## Requirements

- Linux (Fedora, Rocky Linux, AlmaLinux, Debian, etc.).
- PHP CLI 8.1 or later on a 64-bit platform.
- PHP sockets extension for UDP; TCP uses PHP streams.

Example Fedora installation:

```bash
sudo dnf install php-cli php-common
php -m | grep -i sockets
```

If sockets are absent, install the package providing the sockets extension for
your PHP distribution, or use TCP-only mode.

## Quick start

```bash
php main.php --help
php main.php --version
php main.php example.org
php main.php example.org --type A,AAAA,MX --json
php main.php example.org --server 1.1.1.1 --tcp --stats
php main.php example.org --server '[2606:4700:4700::1111]:53' --ipv6-only
php main.php _dmarc.example.org --type TXT
php main.php _xmpp-server._tcp.example.org --type SRV
php main.php example.org --type HTTPS
php main.php example.org --type DNSKEY --request-dnssec
php main.php example.org --type TYPE257 --json
```

The default lookup type is A. Numeric codes and comma-separated types are
supported. Use the exact DNS name; no search domain expansion is performed.
For internationalized names, pass their ASCII Punycode representation.

## Options

| Option | Description |
| --- | --- |
| `-t, --type TYPE` | DNS record type or comma-separated list |
| `-s, --server IP[:PORT]` | Override the configured DNS servers |
| `--tcp` | Use TCP directly |
| `--request-dnssec`, `--dnssec` | Set the EDNS DNSSEC OK bit |
| `--no-follow-cnames` | Return the CNAME at the requested owner without following it |
| `--ipv4-only`, `--ipv6-only` | Restrict DNS **server transport** address family |
| `--json` | Machine-readable output |
| `-v, --verbose` | Additional record information |
| `--stats` | Resolver and cache statistics (stderr when JSON is enabled) |
| `--debug` | Debug diagnostics on stderr |
| `--no-cache` | Disable the process-local cache |
| `--version`, `--help` | Show the version or usage |

A transport family does not restrict record types: an IPv4 DNS server can
return AAAA records and vice versa.

## Resolver behavior and limitations

By default, the tool reads numeric nameserver addresses in
`/etc/resolv.conf`. It does not silently fall back to external public DNS
servers, and it does not implement the complete NSS or systemd-resolved API.
Select a server explicitly when needed. A loopback nameserver normally
requires a running local resolver. IPv6 scope identifiers are not supported.

The resolver sends recursive queries to the selected DNS server. It is not
an iterative resolver, traceroute tool, or a routing-table inspector.
The name of the repository is retained for compatibility.

DNSSEC resource records are decoded for diagnostics, including key and
signature fields; **their signatures and authentication chain are not
validated**. The DNSSEC request flag requests records, not validation.
For explicit DNSSEC record inspection, select the desired type. SVCB/HTTPS
service parameters retain their numeric keys and hexadecimal wire values.
Unsupported record types are represented as hexadecimal data.
ANY is a diagnostic request and is not guaranteed to return all types;
the result may contain authority and additional records.

TTL caching is local to the PHP process and is not persistent between separate
CLI invocations. Entries expire at the earliest TTL of their records.
Oversized answer sets are not cached rather than cached partially.
No negative-response caching is implemented. Multiple query types can
return partial success: JSON includes `type_errors`, and the CLI emits
per-type errors to stderr. A total failure exits nonzero. JSON distinguishes
DNSSEC requested from DNSSEC validated.

DNS traffic is ordinary UDP/TCP, not encrypted. Queries are made only when
the CLI is invoked. No service is installed, and Apache, PHP-FPM, privileges,
and SELinux policy changes are not required for normal CLI use. Keep the
utility local; it is not designed as an unrestricted public web endpoint.

## Code layout

- `main.php`: record types, record model, TTL cache, resolver, packet parser,
  transport, and CLI entry point. The CLI runs only when invoked directly.
- `tests/test_main.php`: offline, deterministic packet and cache regression tests.
- `Makefile`: convenience targets for lint and tests.
- `LICENSE`: original GPLv3 license.
- `CHANGELOG.md`: changes in this release.

The code uses native PHP types and ordinary functions so it can be inspected
and edited without a framework or package manager.

## Tests

```bash
make lint
make test
# or:
php -l main.php
php tests/test_main.php
```

The 30 regression cases use synthetic DNS packets and do not require Internet
access. For live transport verification on a machine with PHP and network
access, compare the ordinary CLI lookup and a forced TCP lookup for a known
domain. Tests are supplied for local execution; PHP was unavailable in the
environment where this release was prepared, so they have not been executed
there.

## Protocol references

- RFC 1035 — DNS message and resource record format
- RFC 4034 — DNSSEC resource records
- RFC 9460 — SVCB and HTTPS service binding records
