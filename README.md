# `ANYCRUDE/hqs-audit-action`

This composite action runs [HQ-Sphere](https://github.com/ANYCRUDE/pg_hqsphere) on a directory or an existing `.hqsnap`. The runner needs Bash, curl and Python 3.9+ on Linux x86_64, Linux arm64 or macOS arm64. The installer checks the archive name, SHA-256 digest, single binary and reported version before adding `hqs` to PATH. The archive and checksum come from the same release. A checksum alone does not authenticate the publisher. Legacy macOS archives may include an ignored AppleDouble metadata record (`._hqs`).

## Quick start

The example uses a local checkout of this action. In a consumer repository, replace `./` with `ANYCRUDE/hqs-audit-action@<reviewed-commit>` and select an available CLI tag. Keep reports outside the scanned directory on reused runners.

```yaml
name: HQ-Sphere audit
on: [push, pull_request]
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: scan
        uses: ./
        with:
          path: "."
          strict: "true"
          version: "v0.2.0"
          sarif-file: "${{ runner.temp }}/hqs.sarif"
          snapshot-file: "${{ runner.temp }}/current.hqsnap"
```

The action writes local files. Any subsequent SARIF or artifact upload is a separate workflow step. Review filenames and metadata before sharing a report. Linux arm64 runners (`ubuntu-24.04-arm`) need `hqs-linux-arm64.tar.gz` and `hqs-linux-arm64.sha256` in the selected release. The first planned pair is for `v0.2.1`. Explicit tags are never substituted. Older builds have different coverage and error handling. Changes in a local checkout of HQ-Sphere require a published CLI version before this action can download them.

For a shared baseline, pin the same CLI tag on all runners. Once the three archives are published, use `version: "v0.2.1"` for both producers and readers. The older CLI cannot open HQSNAP02. Rebuild the baseline from trusted files for SHA-256 verification. With a v1 baseline and a v2 snapshot the Action reports `mixed_hqs1` and zero verified matches.

Для общего эталона закрепите одну версию CLI на всех платформах. После публикации трёх архивов задайте `version: "v0.2.1"` при создании и чтении снимков. CLI v0.2.0 не читает HQSNAP02. Для сверки SHA-256 пересоберите эталон из доверенных файлов. Если сравнить v1 и v2, Action вернёт `mixed_hqs1` и ноль подтверждённых совпадений.

## Rules

| Rule | Severity | Signal |
| --- | --- | --- |
| `HQ001` | High | Suspicious spatial or PCM low bits in supported PNG, VP8L WebP, BMP and WAV files |
| `HQ002` | High | At least 16 bytes after the end of a recognized media container |
| `HQ003` | High | Structured segment inside a noisy non-media blob |
| `HQ004` | Medium | High noise share under a source or text extension |

These are statistical indicators for review. A structural match cannot certify identical bytes.

## Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `path` | `.` | Directory or `.hqsnap` archive to audit |
| `version` | `v0.2.1` on Linux arm64, `v0.2.0` elsewhere | Release tag of `ANYCRUDE/pg_hqsphere` to fetch |
| `strict` | `true` | Exit 2 on any High finding or new High alert in the comparison |
| `sarif-file` | `hqs-audit.sarif` | Output path for SARIF 2.1.0 report |
| `snapshot-file` | `""` | Optional copy of the exact snapshot used for reports |
| `baseline-snapshot` | `""` | Optional baseline `.hqsnap` for `hqs diff` |

## Outputs

- `sarif-file` — path to generated SARIF 2.1.0 report
- `high-count` — count of `High` severity findings
- `medium-count` — count of `Medium` severity findings
- `skipped-count` — number of size-skipped files, or `unknown` when unavailable
- `integrity-mode`, `unchanged-count`, `structural-match-count`, `byte-verified-unchanged-count`, `unanalyzed-count` — baseline comparison coverage, see [snapshot formats](#hqsnap01-and-hqsnap02)

## Behavior and local checks

The action captures a directory once and uses the same snapshot for JSON counts, SARIF and the optional baseline diff. It copies a file input without rescanning its source directory. Existing reports inside the scanned tree are ordinary inputs. Use distinct paths for the source, baseline and both outputs. Symbolic link destinations and aliases are rejected.

A strict finding returns 2 **after** reports are saved. Medium findings and size skips alone do not fail the step. Skips produce a workflow warning, so check `skipped-count` separately when full coverage is required. Input, format, command and write errors return 1. Both reports are staged before replacement. Each rename is atomic on its own filesystem. Two destinations cannot be replaced as one transaction.

The regression suite uses a real local CLI, synthetic input files, and a simulated release download. It does not contact GitHub.

```bash
python3 tests/test_action.py "$(command -v hqs)"
```

## Ecosystem & Licensing

Part of the [**ANYCRUDE HQ-Sphere Ecosystem**](https://github.com/ANYCRUDE/pg_hqsphere) (landing: https://anycrude.github.io/pg_hqsphere/). Dual-licensed under **GNU AGPL-3.0** or the **HQ-Sphere Commercial License**.

## HQSNAP01 and HQSNAP02

The Action creates a local SARIF 2.1.0 file. Uploading requires a separate step and permissions. Review paths, locations and rule messages first. The same-release SHA-256 checks archive bytes without independently authenticating the publisher. The Action ref and CLI tag are separate. The Action defaults to v0.2.1 on Linux arm64 and v0.2.0 elsewhere. Linux arm64 requires a published archive.

HQS1 (56 bytes) can match even for A → D. Two HQSNAP02 snapshots also require equal SHA-256 digests for unchanged_count. With two HQSNAP01 files this count remains structural. With mixed versions it is zero. Check byte_verified_unchanged_count and unanalyzed_count separately. Only new High alerts make diff --strict return 2. CRC32 detects accidental corruption. Trust the snapshot source before relying on stored digests.

Action создаёт локальный файл SARIF 2.1.0. Загрузка требует отдельного шага и прав. Перед отправкой проверьте пути, позиции и тексты правил. SHA-256 из того же релиза проверяет архив и не подтверждает независимо его автора. Версия Action и тег CLI выбираются отдельно. Для Linux arm64 версия CLI по умолчанию — v0.2.1, для остальных платформ — v0.2.0. Для установки нужен опубликованный архив.

Даже при замене A → D отпечаток HQS1 (56 байт) может совпасть. Для двух HQSNAP02 счётчик unchanged_count требует также совпадения SHA-256. Для двух HQSNAP01 он учитывает структуру, для разных версий равен нулю. Отдельно смотрите byte_verified_unchanged_count и unanalyzed_count. Только новые сигналы High дают код 2 в diff --strict. CRC32 выявляет случайные повреждения. Прежде чем доверять сохранённым хешам, проверьте источник снимков.

With a baseline, `structural-match-count`, `byte-verified-unchanged-count` and `unanalyzed-count` report structural matches, byte-verified unchanged files and unanalyzed files. For A → D, CLI v0.2.1 reports 1, 0, 0. CLI v0.2.0 lacks these fields and returns `unknown` through the Action for each. Without a baseline these outputs are empty. In strict mode the Action exits 2 for current High findings or new High alerts in the diff.

При сравнении с базовым снимком `structural-match-count` показывает структурные совпадения, `byte-verified-unchanged-count` — подтверждённое равенство байтов, `unanalyzed-count` — число файлов без анализа. Для A → D с CLI v0.2.1 получаем 1, 0, 0. В v0.2.0 этих полей нет, Action выводит `unknown` для каждого. Без базового снимка выходы пусты. В строгом режиме Action возвращает 2 при текущих сигналах High или новых High в сравнении.
