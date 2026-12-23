"""Run the configured KYC raw-image retention sweep from cron/systemd."""
from __future__ import annotations

from backend.app.main import _run_kyc_retention_sweep, create_app
from sqlalchemy import text


def main() -> int:
    app = create_app()
    try:
        with app.state.engine.begin() as conn:
            row = conn.execute(text("SELECT id,email,name FROM accounts WHERE role='superadmin' AND disabled=0 ORDER BY created_at LIMIT 1")).first()
            if not row:
                raise RuntimeError("Retention sweep requires one enabled superadmin bootstrap account")
            result = _run_kyc_retention_sweep(conn, app, dict(row._mapping))
        failures = 0
        for key in result.pop("pending_blob_keys", []):
            try: app.state.blobs.delete(key)
            except Exception: failures += 1
        if failures:
            print(f"KYC retention sweep committed metadata but {failures} raw image deletion(s) failed")
            return 1
        print(f"KYC retention sweep complete: deleted_image_blobs={result['deleted_image_blobs']}, sessions_updated={result['sessions_updated']}, retention_days={result['retention_days']}")
        return 0
    finally:
        app.state.engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
