"""Blob storage: local filesystem for development, S3/MinIO when configured."""
from __future__ import annotations

import os
from pathlib import Path


class BlobStore:
    def __init__(self, root: str | None = None):
        self.root = Path(root or os.getenv("BLOB_DIR", "backend/data/blobs")).resolve()
        self.bucket = os.getenv("S3_BUCKET", "").strip()
        self.endpoint = os.getenv("S3_ENDPOINT_URL", "").strip()
        self._client = None
        if self.bucket:
            import boto3
            self._client = boto3.client(
                "s3",
                endpoint_url=self.endpoint or None,
                region_name=os.getenv("S3_REGION", "us-east-1"),
                aws_access_key_id=os.getenv("S3_ACCESS_KEY_ID") or None,
                aws_secret_access_key=os.getenv("S3_SECRET_ACCESS_KEY") or None,
            )
        else:
            self.root.mkdir(parents=True, exist_ok=True)

    def put(self, key: str, body: bytes, content_type: str) -> None:
        if self._client:
            self._client.put_object(Bucket=self.bucket, Key=key, Body=body, ContentType=content_type)
            return
        path = (self.root / key).resolve()
        if self.root not in path.parents:
            raise ValueError("invalid storage key")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)

    def get(self, key: str) -> bytes | None:
        if self._client:
            try:
                return self._client.get_object(Bucket=self.bucket, Key=key)["Body"].read()
            except self._client.exceptions.NoSuchKey:
                return None
        path = (self.root / key).resolve()
        if self.root not in path.parents or not path.exists():
            return None
        return path.read_bytes()

    def delete(self, key: str) -> None:
        if self._client:
            self._client.delete_object(Bucket=self.bucket, Key=key)
            return
        path = (self.root / key).resolve()
        if self.root in path.parents:
            path.unlink(missing_ok=True)

