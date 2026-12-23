"""Create or verify an Ed25519-signed audit chain head file.

Export example: AUDIT_ANCHOR_PRIVATE_KEY_B64=... python -m backend.tools.audit_anchor export audit-head.json
Verify example: AUDIT_ANCHOR_PUBLIC_KEY_B64=... python -m backend.tools.audit_anchor verify audit-head.json
Keep the exported JSON away from the application host to make it an independent anchor.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

from sqlalchemy import create_engine

from backend.app.audit_anchor import sign_anchor, verify_anchor
from backend.app.main import _db_url, _verify_audit_chain


def main() -> int:
    parser = argparse.ArgumentParser(description="Export or verify a Lipi signed audit head")
    sub = parser.add_subparsers(dest="operation", required=True)
    export = sub.add_parser("export", help="sign the current verified audit head")
    export.add_argument("path")
    verify = sub.add_parser("verify", help="verify an exported anchor file")
    verify.add_argument("path")
    args = parser.parse_args()
    if args.operation == "export":
        private_key = os.getenv("AUDIT_ANCHOR_PRIVATE_KEY_B64", "")
        if not private_key:
            print("AUDIT_ANCHOR_PRIVATE_KEY_B64 is required", file=sys.stderr)
            return 2
        engine = create_engine(_db_url(), future=True, pool_pre_ping=True)
        try:
            with engine.connect() as conn:
                head = _verify_audit_chain(conn)
            if not head["valid"]:
                print("Audit chain is invalid; refusing to anchor it", file=sys.stderr)
                return 2
            anchor = sign_anchor(head["checked_entries"], head["last_hash"], int(time.time()), private_key)
            with open(args.path, "w", encoding="utf-8") as file:
                json.dump(anchor, file, ensure_ascii=False, sort_keys=True, indent=2)
                file.write("\n")
            os.chmod(args.path, 0o600)
            print(f"signed audit head: sequence={head['checked_entries']} path={args.path}")
            return 0
        finally:
            engine.dispose()
    public_key = os.getenv("AUDIT_ANCHOR_PUBLIC_KEY_B64", "")
    if not public_key:
        print("AUDIT_ANCHOR_PUBLIC_KEY_B64 is required", file=sys.stderr)
        return 2
    with open(args.path, encoding="utf-8") as file:
        anchor = json.load(file)
    if not verify_anchor(anchor, public_key):
        print("anchor signature invalid", file=sys.stderr)
        return 1
    print(f"anchor signature valid: sequence={anchor['sequence_no']} last_hash={anchor['last_hash']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
