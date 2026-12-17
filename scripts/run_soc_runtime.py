"""Bootstrap or run the local backend. This script never installs/pulls models."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from socai.config import ensure_local_secrets, load_env_file


def main() -> None:
    parser = argparse.ArgumentParser(description="SOC runtime local server")
    parser.add_argument("--bootstrap", action="store_true", help="Generate missing local service keys only")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--db", type=Path, help="Use a separate SQLite file, for example for local acceptance tests")
    args = parser.parse_args()
    load_env_file()
    if args.bootstrap:
        added = ensure_local_secrets()
        print("Local keys configured. Added names: " + (", ".join(added) or "none (existing keys kept)"))
        return
    if args.db:
        os.environ["SOC_RUNTIME_DB"] = str(args.db.resolve())
    import uvicorn

    uvicorn.run("socai.api.app:create_app", factory=True, host="127.0.0.1", port=args.port, workers=1, access_log=False, log_level="info")


if __name__ == "__main__":
    main()
