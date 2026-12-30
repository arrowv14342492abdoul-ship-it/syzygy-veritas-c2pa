# Security Policy — `@syzygy-pqc/veritas-c2pa`

- **Portable Audited PQC Runtime (`1` Dependency):** Uses `@noble/post-quantum` (`ML-DSA-87` FIPS 204 + `SLH-DSA-SHAKE-256s` FIPS 205) with zero external OpenSSL binary shell-outs.
- **Fail-Closed Verification Default:** `verify` rejects any artifact or manifest unless an explicit trusted public key anchor (`--pub <pub.json>`) is provided, preventing attacker self-signed public-key substitution.
- **Downgrade & Tamper Protection:** Cryptographically binds algorithm IDs, signer `kid`, and optional archival `SLH-DSA-SHAKE-256s` presence inside RFC 9052 `COSE_Sign1` protected headers wrapped in ISO/IEC 19566-5 JUMBF boxes.
- **Vulnerability Disclosure:** Report security issues via GitHub Security Advisories or `security@syzygy-pqc.eu` (**Syzygy Holdings B.V.**, Netherlands · Standalone EU Entity).
