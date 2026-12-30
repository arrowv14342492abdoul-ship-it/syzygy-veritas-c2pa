# `@syzygy-pqc/veritas-c2pa`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fveritas-c2pa?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/veritas-c2pa)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=veritas-c2pa&cliff=cnsa2-cra-nis2-jan1&sku=syzygy-veritas-c2pa-cli)
<!-- SYZYGY_W87_BADGES_END -->

Portable Post-Quantum **C2PA 2.1 ISO/IEC 19566-5 JUMBF & RFC 9052 `COSE_Sign1`** Provenance Signer and Fail-Closed Tamper Verifier powered by **`@noble/post-quantum`** (**NIST FIPS 204 `ML-DSA-87`** 4,627 B + optional orthogonal **NIST FIPS 205 `SLH-DSA-SHAKE-256s`** 29,792 B archival signatures).

Built by **Syzygy Holdings B.V.** (Netherlands / EU) and **Syzygy Defense, Inc.** (United States, standalone entities) to protect AI-generated media (EU AI Act Art. 50), aerospace CAD/STEP models, 5-axis CNC G-code toolpaths, and GLB digital twins.

## Features (v1.1.0)

- **1 Single Audited Runtime Dependency (`@noble/post-quantum@^0.8.0`)**: Runs identically on Linux, macOS, Windows, and GitHub Actions with **zero external OpenSSL 3.5+ shell-outs**.
- **Real Binary Container Provenance (`src/jumbf.mjs` & `src/coseCbor.mjs`)**:
  - Embeds and extracts real **ISO/IEC 19566-5 JUMBF (`jumb`/`jumd`/`cbor`)** superboxes directly into **PNG `caBX`** chunks (with IEEE 802.3 CRC-32) and **JPEG `APP11` (`0xFFEB`, `CI="JP"`)** multi-packet segments.
  - Signs deterministic RFC 8949 CBOR payloads inside **RFC 9052 CBOR Tag-18 `COSE_Sign1`** envelopes with exclusion-aware `SHA-256`, `SHA-384`, and `SHA3-512` hard bindings.
- **Fail-Closed Trust Anchor Verification**: `verify` strictly requires `--pub <pub.json>` and rejects untrusted/self-signed public-key substitution unless explicit `--allow-self-signed-demo` is opted into for local testing.
- **Accurate IPTC `digitalSourceType` & EU AI Act Art. 50**: Automatically emits `digitalCreation` for CAD/CNC G-code, `digitalCapture` for media, or `trainedAlgorithmicMedia` + `eu.ai_act.art50.disclosure` when `--ai-generated` is declared.
- **Comment-Stripped Anti-Stuxnet CNC G-Code Guard**: Strips `(...)` and `;...` comments before extracting spindle (`S`), feed (`F`), and 5-axis RTCP (`G43.4`) metadata, detecting any 1-byte tamper instantly.
- **SARIF 2.1.0, CycloneDX 1.6 CBOM & GitHub Action (`action.yml`)**: Native `--format sarif` and `--format cbom` outputs.

## Usage

Install via `yarn`:

```bash
yarn add @syzygy-pqc/veritas-c2pa
```

Run the portable self-test (PNG `caBX`, JPEG `APP11`, G-code tamper & fail-closed trust check):

```bash
node bin/syzygy-veritas.mjs self-test
```

Generate a portable ML-DSA-87 + SLH-DSA-256s key bundle, embed provenance into a PNG/JPEG, and verify fail-closed:

```bash
node bin/syzygy-veritas.mjs keygen --out-dir ./keys
node bin/syzygy-veritas.mjs sign --in ./photo.png --key ./keys/veritas-pqc.priv.json --out-binary ./photo.signed.png --ai-generated
node bin/syzygy-veritas.mjs verify --in ./photo.signed.png --pub ./keys/veritas-pqc.pub.json
node bin/syzygy-veritas.mjs inspect --in ./photo.signed.png
```

Sign a 5-axis CNC G-code or CAD file with dual ML-DSA-87 + SLH-DSA-256s detached provenance:

```bash
node bin/syzygy-veritas.mjs sign --in ./part.nc --key ./keys/veritas-pqc.priv.json --out ./part.c2pa.json --dual-pqc
node bin/syzygy-veritas.mjs verify --in ./part.nc --manifest ./part.c2pa.json --pub ./keys/veritas-pqc.pub.json --format sarif
```

## License

Apache-2.0 — Copyright © 2026 Syzygy Holdings B.V. & Syzygy Defense, Inc.

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster provenance automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Action (`action.yml`), SARIF 2.1.0 & CycloneDX 1.6 CBOM | **€0 Forever** | `yarn add @syzygy-pqc/veritas-c2pa` |
| **Pro License (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`, `skuId: syzygy-veritas-c2pa-cli`) | **€1,500/mo** (`€15,000/yr`) | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=veritas-c2pa&cliff=cnsa2-cra-nis2-jan1&sku=syzygy-veritas-c2pa-cli) |
| **Enterprise Suite (`VERITAS Formal C2PA Suite`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=veritas-c2pa&cliff=cnsa2-cra-nis2-jan1&sku=syzygy-veritas-c2pa-cli) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/veritas-c2pa-seal`) | **Micro-metered** | [`veritas-c2pa-seal`](https://syzygy-pqc.eu/api/x402/invoke/veritas-c2pa-seal) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
