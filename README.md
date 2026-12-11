# `ANYCRUDE/hqs-audit-action`

Drop-in GitHub Action for **supply-chain integrity, binary anomaly, and multi-format media steganography auditing** powered by [**`ANYCRUDE/pg_hqsphere`**](https://github.com/ANYCRUDE/pg_hqsphere) (`HQ-Sphere Core`).

Runs in **~2 seconds** using the SHA-256 verified prebuilt `hqs` binary — zero Rust compilation in your CI.

## Quick Start (6 lines of YAML)

```yaml
name: HQ-Sphere Security Audit
on: [push, pull_request]

permissions:
  security-events: write

jobs:
  hq-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Audit repository & uploads
        uses: ANYCRUDE/hqs-audit-action@v1
        with:
          path: "."
          strict: "true"
          sarif-file: "hqs-audit.sarif"

      - name: Upload SARIF to GitHub Security tab
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: hqs-audit.sarif
```

## Rules Detected

| Rule ID | Severity | What It Catches |
| :--- | :---: | :--- |
| `HQ001` | `High` | Spatial/PCM **LSB steganography** (PNG, lossless WebP `VP8L`, BMP, 8/16-bit WAV PCM) via RS Steganalysis + Chi-Square PoV, with flat UI screenshot guard |
| `HQ002` | `High` | Unexpected **trailing payload after container EOF** (`PNG IEND`, `JPEG FF D9`, `WebP/WAV RIFF`, `BMP`) |
| `HQ003` | `High` | Structured/plaintext payload **embedded inside high-entropy encrypted/compressed blobs** (`O(1)`-RAM dipole-gated X-Ray, 0 false alarms on 13+ UTF-8/UTF-16 scripts) |
| `HQ004` | `Medium` | High-entropy encrypted/compressed binary masquerading under a source/text extension (`.rs`, `.py`, `.js`, `.sql`, etc.) |

## Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `path` | `.` | Directory or `.hqsnap` archive to audit |
| `version` | `v0.2.0` | Release tag of `ANYCRUDE/pg_hqsphere` to fetch |
| `strict` | `true` | Fail the job (exit code 2) if any `High` finding is detected |
| `sarif-file` | `hqs-audit.sarif` | Output path for SARIF 2.1.0 report |
| `snapshot-file` | `""` | Optional path to also save a CRC32-verified `.hqsnap` snapshot |
| `baseline-snapshot` | `""` | Optional baseline `.hqsnap` to run algebraic `hqs diff` (`XOR_OBF`, `REORDER`, new alerts) |

## Outputs

- `sarif-file` — path to generated SARIF 2.1.0 report
- `high-count` — count of `High` severity findings
- `medium-count` — count of `Medium` severity findings

## Ecosystem & Licensing

Part of the [**ANYCRUDE HQ-Sphere Ecosystem**](https://github.com/ANYCRUDE/pg_hqsphere) (landing: https://anycrude.github.io/pg_hqsphere/). Dual-licensed under **GNU AGPL-3.0** or the **HQ-Sphere Commercial License**.
