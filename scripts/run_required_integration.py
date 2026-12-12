"""Required targeted CI integration suite; a skipped test is a failure."""
import argparse
import sys
import unittest
from pathlib import Path

# Running a file under scripts/ does not put the repository on sys.path.
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("pattern",choices=[
        "test_coding_runtime.py","test_orchestration.py","test_codex_host_opt_in.py",
        "test_vault_live.py","test_prompt_injection_evaluation.py"])
    parser.add_argument("--minimum",type=int,required=True)
    args=parser.parse_args()
    suite=unittest.defaultTestLoader.discover(str(ROOT / "tests"),pattern=args.pattern)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    if result.skipped:
        print("Unexpected integration skip",file=sys.stderr)
    return 0 if result.wasSuccessful() and not result.skipped and result.testsRun>=args.minimum else 1

if __name__=="__main__":
    sys.exit(main())
