"""Required real Ruff integration smoke test; no skipped tests."""
import os

from pr_guardian_ruff import Ruff


def main():
    checker=Ruff(os.environ["GUARDIAN_RUFF_BIN"])
    before="def example():\n    return missing  # noqa: F821\n"
    after="\n"+before+"\ndef broken(items=[]):\n    return items\n"
    baseline=checker.analyze(before)
    if not any(item.code=="F821" for item in baseline):
        raise RuntimeError("Pinned Ruff missed the undefined-name fixture.")
    added=checker.new_findings(before,after)
    if not any(item.code=="B006" for item in added):
        raise RuntimeError("Pinned Ruff missed the new mutable-default fixture.")
    if any(item.code=="F821" for item in added):
        raise RuntimeError("Ruff incorrectly reported pre-existing shifted diagnostics.")
    if checker.analyze("def clean():\n    return 42\n"):
        raise RuntimeError("Ruff rejected the clean fixture.")
    print("Pinned Ruff integration verified: baseline, new defect, suppression and clean source.")


if __name__=="__main__":
    main()
