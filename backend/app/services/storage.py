"""Object storage (MinIO). The client is blocking, so calls run in a thread."""

from __future__ import annotations

import asyncio
from io import BytesIO

import structlog

from app.config import get_settings

logger = structlog.get_logger(__name__)


class StorageError(Exception):
    """The object store refused the request or could not be reached."""


def _client():
    import urllib3
    from minio import Minio

    settings = get_settings()
    return Minio(
        settings.MINIO_ENDPOINT,
        access_key=settings.MINIO_ROOT_USER,
        secret_key=settings.MINIO_ROOT_PASSWORD,
        secure=settings.MINIO_SECURE,
        # The default retries for minutes when the server is down.
        http_client=urllib3.PoolManager(
            timeout=urllib3.Timeout(connect=3, read=60), retries=urllib3.Retry(total=1)
        ),
    )


def _put(bucket: str, key: str, data: bytes, content_type: str) -> None:
    client = _client()
    if not client.bucket_exists(bucket):
        client.make_bucket(bucket)
    client.put_object(bucket, key, BytesIO(data), length=len(data), content_type=content_type)


def _get(bucket: str, key: str) -> bytes:
    response = _client().get_object(bucket, key)
    try:
        return response.read()
    finally:
        response.close()
        response.release_conn()


async def put(bucket: str, key: str, data: bytes, content_type: str) -> None:
    try:
        await asyncio.to_thread(_put, bucket, key, data, content_type)
    except Exception as exc:
        raise StorageError(str(exc)) from exc
    logger.info("storage.put", bucket=bucket, key=key, size=len(data))


async def get(bucket: str, key: str) -> bytes:
    try:
        return await asyncio.to_thread(_get, bucket, key)
    except Exception as exc:
        raise StorageError(str(exc)) from exc
