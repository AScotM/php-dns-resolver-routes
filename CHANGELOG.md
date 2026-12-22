# Changelog

## 2.0.0

- Use local resolver configuration by default instead of fixed public DNS.
- Validate the response question before acting on negative replies or TC.
- Enforce packet-name boundaries, backward compression pointers, and name length.
- Follow CNAME chains by owner, preserving aliases and excluding unrelated answers.
- Separate direct and CNAME-following cache entries; preserve original TTL age.
- Skip caching oversized record collections instead of truncating them.
- Accept service labels containing underscores and numeric TYPE identifiers.
- Decode DS, DNSKEY, RRSIG, NSEC, SVCB, HTTPS and CAA records.
- Report partial multi-type failures and distinguish DNSSEC requests from validation.
- Validate custom DNS ports and support bare IPv6 server addresses.
- Escape unsafe terminal output and substitute invalid UTF-8 in JSON.
- Add a direct-execution guard, version option, README and offline regression suite.
