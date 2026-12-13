"""Real binary checks for both additional security/complexity analyzers."""
import os
from pr_guardian_security_metrics import SecurityMetrics


def main():
    checker=SecurityMetrics(os.environ["GUARDIAN_BANDIT_BIN"],os.environ["GUARDIAN_RADON_BIN"])
    before="def old():\n    return eval('fixture')  # nosec\n"
    after="\n"+before+"\ndef changed(value):\n"
    after+="".join(f"    if value == {i}: return {i}\n" for i in range(12))
    after+="    return exec('fixture')\n"
    old=checker.analyze(before)
    if not any(item.origin=="bandit:B307" for item in old):
        raise RuntimeError("Bandit missed the suppressed eval fixture.")
    new=checker.new_findings(before,after)
    if not any(item.origin=="bandit:B102" for item in new):
        raise RuntimeError("Bandit missed the new dynamic execution fixture.")
    if any(item.origin=="bandit:B307" for item in new):
        raise RuntimeError("Bandit reported an unchanged shifted baseline.")
    if not any(item.origin=="radon:CC" for item in new):
        raise RuntimeError("Radon missed the complex function fixture.")
    if checker.analyze("def clean():\n    return 42\n"):
        raise RuntimeError("Unexpected diagnostic on clean fixture.")
    checker.analyze("x=1\n")
    print("Pinned Bandit and Radon integration verified: security, complexity, baseline and clean source.")


if __name__=="__main__":
    main()
