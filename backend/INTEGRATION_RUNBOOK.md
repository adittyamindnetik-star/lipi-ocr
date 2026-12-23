# PostgreSQL and MinIO local proof runbook

This is a local integration setup. It does not provision a hosted database or object store. Compose contains image/version references and environment-variable names only; generate the local values in an ignored `.env` file.

## Start the services

1. Copy `backend/.env.example` to the repository root as `.env` and set unique local values for `POSTGRES_PASSWORD`, `MINIO_ROOT_USER`, and `MINIO_ROOT_PASSWORD`. Keep the file untracked.
2. Set `POSTGRES_DB=lipi`, `POSTGRES_USER=lipi`, `S3_ENDPOINT_URL=http://127.0.0.1:9000`, `S3_REGION=us-east-1`, `S3_BUCKET=lipi-tests`, `S3_ACCESS_KEY_ID` and `S3_SECRET_ACCESS_KEY` to the local MinIO credentials. Also set `LIPI_TEST_DATABASE_URL` to a PostgreSQL URL for the local database and `LIPI_TEST_BLOB_MODE=s3`.
3. Start Compose with `docker compose -f compose.yaml up -d`.
4. Open `http://127.0.0.1:9001` and create the `lipi-tests` bucket. The test credentials are read by the backend process and are never included in a report.

## Run the full suite against both services

Activate the project environment, load the ignored `.env` into that process, and run:

```sh
python -m unittest discover -s backend/tests -v
```

`test_api.py` creates a random PostgreSQL schema for each test and removes it afterward. Its blob wrapper delegates object operations to the configured S3/MinIO bucket. The suite still uses synthetic inputs and mock recognition/biometric providers. It does not measure production provider accuracy.

## Stop and remove local service data

```sh
docker compose -f compose.yaml down
```

Add `-v` only when intentionally deleting the local PostgreSQL and MinIO volumes. This runbook was added with the audit fixes; Compose and the PostgreSQL/MinIO test path were not executed in the current environment because the Docker and Podman CLIs were unavailable.
