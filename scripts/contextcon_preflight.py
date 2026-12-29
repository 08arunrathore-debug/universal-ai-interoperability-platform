"""Inventory trusted local CLI versions; never claim live Meko acceptance."""

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

CANDIDATES = {
    "meko": None,  # Local binary version is distinct from Meko platform releases.
    "codex": "0.172.0-alpha.2",
    "opencode": "2.7.0",
    "ollama": "0.40.26",
}
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?"
PREFIX = {
    "meko": r"(?:meko(?: version)?[ :]+)?",
    "codex": r"codex(?:-cli)?[ :]+",
    "opencode": r"(?:opencode(?: version)?[ :]+)?",
    "ollama": r"(?:ollama version is |Warning: client version is )",
}


def parse_version(name, output):
    """Accept a single unambiguous CLI version, not dependency/server logs."""
    matches = re.findall(
        rf"^{PREFIX[name]}v?({VERSION})\s*$", output, flags=re.MULTILINE
    )
    return matches[0] if matches and len(set(matches)) == 1 else None


def probe(name, expected):
    result = {"tool": name, "expected": expected, "observed": None}
    binary = shutil.which(name)
    if binary is None:
        return {**result, "status": "missing"}
    try:
        # Operator supplies a trusted PATH. Do not inherit tokens, active
        # configuration, working directory, or remote model environment.
        with tempfile.TemporaryDirectory(prefix="contextcon-version-") as home:
            env = {
                "PATH": os.defpath,
                "HOME": home,
                "XDG_CONFIG_HOME": home,
                "XDG_DATA_HOME": home,
                "XDG_STATE_HOME": home,
                "CODEX_HOME": home,
                "OLLAMA_HOST": "127.0.0.1:11434",
                "LANG": "C",
            }
            completed = subprocess.run(
                [str(Path(binary).resolve()), "--version"],
                cwd=home,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=10,
                check=False,
            )
    except subprocess.TimeoutExpired:
        return {**result, "status": "timeout"}
    except OSError:
        return {**result, "status": "execution_error"}
    if completed.returncode:
        return {**result, "status": "nonzero_exit"}
    observed = parse_version(name, completed.stdout + "\n" + completed.stderr)
    if observed is None:
        return {**result, "status": "unrecognized_version"}
    status = "unpinned" if expected is None else (
        "match" if observed == expected else "version_mismatch"
    )
    return {**result, "observed": observed, "status": status}


def inventory(pins):
    results = [probe(name, pins[name]) for name in CANDIDATES]
    return {
        "schema": 1,
        "version_checks_passed": all(row["status"] == "match" for row in results),
        "live_integration_verified": False,
        "competition_eligibility_verified": False,
        "tools": results,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name, default in CANDIDATES.items():
        parser.add_argument(f"--{name}-version", default=default)
    args = parser.parse_args(argv)
    pins = {name: getattr(args, f"{name}_version") for name in CANDIDATES}
    for name, version in pins.items():
        if version is not None and not re.fullmatch(VERSION, version):
            parser.error(f"--{name}-version requires an exact version, without v")
    report = inventory(pins)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["version_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
