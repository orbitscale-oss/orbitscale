# Advanced fingerprints

Stored on services:

- `jarm`: JARM TLS fingerprint (opt-in; ten TLS connections per service).
- `hassh`: HASSH SSH fingerprint from the version exchange and KEXINIT algorithms.

```bash
orbitscale scan --target 10.0.0.0/24 --ports 443,8443 --modules tcp,tls,http,jarm
orbitscale search --q 'jarm:<hash>'
orbitscale search --q 'has:hassh'
orbitscale search --q 'hassh:<md5>'
```

Search fields: `jarm:<hash>`, `hassh:<hash>`, `has:jarm`, `has:hassh`.
