"""Use a single immutable snapshot for all reports, including a strict failure."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path


def count(report, key):
    value = report[key]
    if type(value) is not int or value < 0:
        raise ValueError(f"Invalid {key} in hqs report")
    return value


def run_hqs(*args, strict_count=None):
    command = [os.environ["HQS_BIN"], *args]
    if strict_count:
        command.append("--strict")
    proc = subprocess.run(command, capture_output=True)
    if proc.returncode != 0 and not (strict_count and proc.returncode == 2):
        message = proc.stderr.decode("utf-8", "replace").strip()
        raise ValueError(f"hqs {args[0]} exited {proc.returncode}. {message}")
    if args[0] == "snapshot":
        return None
    report = json.loads(proc.stdout)
    if strict_count and (proc.returncode == 2) != (count(report, strict_count) > 0):
        raise ValueError(f"Strict exit status disagrees with {strict_count}")
    return report


def same_path(a, b):
    return a.resolve() == b.resolve() or (a.exists() and b.exists() and a.samefile(b))


def output_path(key, inputs):
    raw = os.environ.get(key)
    if not raw:
        return None
    if "\n" in raw or "\r" in raw:
        raise ValueError(f"Invalid newline in {key}")
    path = Path(raw)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError(f"{key} must name a regular file")
    if any(same_path(path, source) for source in inputs):
        raise ValueError(f"{key} conflicts with another input or output")
    return path


def stage(stack, path, source):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        pending = Path(temp.name)
        stack.callback(pending.unlink, missing_ok=True)
        if isinstance(source, Path):
            with source.open("rb") as stream:
                shutil.copyfileobj(stream, temp)
        else:
            temp.write(json.dumps(source, ensure_ascii=False, allow_nan=False).encode() + b"\n")
    return pending


def audit():
    strict = os.environ["STRICT_MODE"].lower()
    if strict not in ("true", "false"):
        raise ValueError("strict must be true or false")
    strict = strict == "true"
    target = Path(os.environ["TARGET_PATH"]).absolute()
    if not os.environ["TARGET_PATH"] or not (target.is_dir() or target.is_file()):
        raise ValueError("Expected a directory or snapshot file")
    inputs = [target]
    baseline = os.environ.get("BASELINE_SNAP")
    if baseline:
        baseline = Path(baseline).absolute()
        if not baseline.is_file():
            raise ValueError("Baseline snapshot is missing or not a regular file")
        inputs.append(baseline)
    snapshot = output_path("SNAPSHOT_FILE", inputs)
    sarif = output_path("SARIF_FILE", inputs + ([snapshot] if snapshot else []))

    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as tmp, ExitStack() as stack:
        current = Path(tmp) / "current.hqsnap"
        if target.is_dir():
            for output in (sarif, snapshot):
                if output and output.exists() and target.resolve() in output.resolve().parents:
                    print("::warning::An existing output is inside the source tree and may be scanned.")
            run_hqs("snapshot", target, "--out", current)
        else:
            shutil.copyfile(target, current)

        report = run_hqs("audit", current, "--json", strict_count="high_count" if strict else None)
        high = count(report, "high_count")
        medium = count(report, "medium_count")
        skipped = count(report, "files_skipped") if "files_skipped" in report else None
        print(f"Audit · High {high} · Medium {medium}")
        if skipped is None or skipped:
            print("::warning::Incomplete audit. Files skipped by size limit = "
                  + (str(skipped) if skipped is not None else "unknown"))
        for finding in report["findings"]:
            # Keep paths and text on a single line even for unusual file names.
            print("Finding", json.dumps(finding, ensure_ascii=False))

        new_alerts = 0
        coverage = {}
        if baseline:
            diff = run_hqs("diff", baseline, current, "--json",
                           strict_count="new_security_alerts" if strict else None)
            new_alerts = count(diff, "new_security_alerts")
            print(f"Comparison · New high alerts {new_alerts}")
            for key in ("structural_match_count", "byte_verified_unchanged_count", "unanalyzed_count"):
                coverage[key] = count(diff, key) if key in diff else "unknown"
            mode = diff.get("integrity_mode", "unknown")
            if mode not in ("structural_hqs1", "mixed_hqs1", "sha256", "unknown"):
                raise ValueError("Unsupported snapshot integrity mode")
            coverage["integrity_mode"] = mode
            coverage["unchanged_count"] = count(diff, "unchanged_count") if "unchanged_count" in diff else "unknown"
            if mode == "sha256":
                print("::notice::HQSNAP02 compares SHA-256 digests. Use a trusted baseline.")
            elif mode == "mixed_hqs1":
                print("::warning::Mixed snapshots. No SHA-256 comparison is possible.")
            else:
                print("::notice::HQSNAP01 compares structure only. A match does not prove byte equality.")
            print(f"Structural matches {coverage['structural_match_count']} · "
                  f"Byte-verified unchanged {coverage['byte_verified_unchanged_count']} · "
                  f"Unanalyzed {coverage['unanalyzed_count']}")
            if "unanalyzed_count" not in diff:
                print("::warning::This CLI version does not report comparison coverage.")
            elif coverage["unanalyzed_count"]:
                print(f"::warning::Incomplete comparisons = {diff['unanalyzed_count']}")
            for change in diff["changes"]:
                print("Change", json.dumps(change, ensure_ascii=False))

        # Stage every requested output before replacing any previous artifact.
        pending = []
        if sarif:
            data = run_hqs("audit", current, "--sarif")
            if data["version"] != "2.1.0" or not isinstance(data["runs"][0]["results"], list):
                raise ValueError("Invalid SARIF 2.1.0 report")
            levels = [item["level"] for item in data["runs"][0]["results"]]
            if levels.count("error") != high or levels.count("warning") != medium:
                raise ValueError("SARIF finding counts disagree with the JSON audit")
            pending.append((stage(stack, sarif, data), sarif))
        if snapshot:
            pending.append((stage(stack, snapshot, current), snapshot))
        for temp, path in pending:
            os.replace(temp, path)

        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
            print(f"high_count={high}", file=out)
            print(f"medium_count={medium}", file=out)
            print(f"skipped_count={skipped if skipped is not None else 'unknown'}", file=out)
            for key, value in coverage.items():
                print(f"{key}={value}", file=out)
            if sarif:
                print("sarif_file=" + os.environ["SARIF_FILE"], file=out)

    return 2 if strict and (high or new_alerts) else 0


if __name__ == "__main__":
    try:
        sys.exit(audit())
    except (OSError, ValueError, TypeError, IndexError, KeyError, RuntimeError) as exc:
        print("hqs audit failed.", json.dumps(str(exc), ensure_ascii=False), file=sys.stderr)
        sys.exit(1)
