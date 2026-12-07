"""Staging harness for the real LogWatcher JSONL export (thin CLI wrapper).

`run_logwatcher_staging` now lives in `staging_assurance`; this module
re-exports it so `python -m scripts.staging_logwatcher` and
`from scripts.staging_logwatcher import run_logwatcher_staging` keep working.
"""

from __future__ import annotations

import argparse
import json

from sentinelgrc.path_security import configured_runtime_root
from assurance.staging_assurance import run_logwatcher_staging


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate LogWatcher JSONL into SentinelGRC staging."
    )
    parser.add_argument("--events", required=True)
    parser.add_argument("--governance-db", required=True)
    parser.add_argument(
        "--input-kind",
        choices={"auto", "event", "alert", "contract"},
        default="auto",
    )
    args = parser.parse_args(argv)
    print(
        json.dumps(
            run_logwatcher_staging(
                args.events,
                args.governance_db,
                args.input_kind,
                runtime_root=configured_runtime_root(),
            ),
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
