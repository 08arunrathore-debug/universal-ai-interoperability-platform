"""Discover a trusted local MCP contract without invoking any provider tools."""
import argparse
import asyncio
import json
import os

from platform_core.meko_contract import probe_contract
from platform_core.meko_provider import MekoUnavailable


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--mode", choices=("read", "write"), required=True)
    parser.add_argument("--approve-local-probe", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = asyncio.run(probe_contract(args.endpoint, mode=args.mode,
            approved=args.approve_local_probe, token=os.environ.get("CONTEXTCON_MEKO_TOKEN")))
    except (ValueError, MekoUnavailable):
        print(json.dumps({"status": "unavailable", "live_acceptance_verified": False}))
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["compatible"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
