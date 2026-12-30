# `@syzygy-pqc/veritas-c2pa`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fveritas-c2pa?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/veritas-c2pa)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=veritas-c2pa&cliff=cnsa2-cra-nis2-jan1&sku=syzygy-veritas-c2pa-cli)
<!-- SYZYGY_W87_BADGES_END -->

Post-Quantum **C2PA 2.1 Provenance Signer & Anti-Tamper Verifier CLI** powered by **OpenSSL 3.5.10** native **NIST FIPS-204 `ML-DSA-87`** (4,627-byte Category-5 lattice signatures).

Built by **Syzygy Holdings B.V.** (Netherlands / EU) and **Syzygy Defense, Inc.** (Delaware, USA) to protect aerospace CAD/STEP models, 5-axis CNC G-code toolpaths (Stuxnet-class kinematic shield), GLB digital twins, and media provenance.

## Features

- **Zero Runtime npm Dependencies**: Pure Node.js + OpenSSL 3.5.10 (`ML-DSA-87`).
- **Dual Cryptographic Hard-Binding**: Signs both the canonical **C2PA 2.1 Claim Manifest** (`c2pa.hash.data`, `c2pa.actions`, `syzygy.pqc.provenance`) and the **raw artifact bytes** using `openssl pkeyutl -sign -rawin`.
- **Anti-Stuxnet CNC Kinematic Guard**: Extracts spindle speed (`S`), feed rate (`F`), and 5-axis RTCP (`G43.4`) block metadata from `.nc`/`.gcode` files and detects any 1-byte modification instantly.

## Usage

Install via `yarn`:

```bash
yarn add @syzygy-pqc/veritas-c2pa
```

Run the live ML-DSA-87 sign/verify & 1-byte tamper rejection self-test:

```bash
node bin/syzygy-veritas.mjs self-test
```

Generate a keypair, sign an artifact, and verify:

```bash
node bin/syzygy-veritas.mjs keygen --out-dir ./keys
node bin/syzygy-veritas.mjs sign --in ./part.nc --key ./keys/ml-dsa-87.priv.pem --out ./part.c2pa.json
node bin/syzygy-veritas.mjs verify --in ./part.nc --manifest ./part.c2pa.json
```

## License

Apache-2.0 — Copyright © 2026 Syzygy Holdings B.V. & Syzygy Defense, Inc.

## Enterprise Pro & Autonomous AI-Agent (x402) Metering

- **Commercial Pro License (€1,250/mo)**: Instant SYZ-PAY-OS self-serve checkout (`skuId: syzygy-veritas-c2pa-cli`) via `https://syzygy-pqc.eu/api/pay/checkout?sku=syzygy-veritas-c2pa-cli` (billed via Standalone EU Entity **Syzygy Holdings B.V.**).
- **Autonomous AI-Agent Pay-Per-Call (`x402`)**: Machine-readable MCP/REST catalog at `https://syzygy-pqc.eu/.well-known/x402.json` and metered execution at `POST https://syzygy-pqc.eu/api/x402/invoke/veritas-c2pa-seal`.

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF / CycloneDX CBOM | **€0 Forever** | `yarn add @syzygy-pqc/veritas-c2pa` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €290/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=veritas-c2pa&cliff=cnsa2-cra-nis2-jan1&sku=syzygy-veritas-c2pa-cli) |
| **Enterprise Suite (`VERITAS Formal C2PA Suite`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=veritas-c2pa&cliff=cnsa2-cra-nis2-jan1&sku=syzygy-veritas-c2pa-cli) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
