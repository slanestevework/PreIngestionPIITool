from __future__ import annotations

import asyncio
import fnmatch
import hmac
import os
from pathlib import Path
import re
import time
import uuid
from urllib.parse import unquote

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

import dq_mcp


UPLOAD_TTL_SECONDS = 60 * 60
UPLOAD_STORAGE_LIMIT = 48 * 1024 * 1024
UPLOAD_COUNT_LIMIT = 8
UPLOAD_LOCK = asyncio.Lock()
UPLOAD_CLEANUP_TASKS: dict[Path, asyncio.Task] = {}


def _upload_files(directory: Path) -> list[Path]:
    return [
        path for path in directory.iterdir()
        if path.is_file() and re.fullmatch(r"[a-f0-9]{32}\.[a-z0-9]+", path.name)
    ]


def _remove_expired_uploads(directory: Path) -> list[Path]:
    now = time.time()
    retained = []
    for path in _upload_files(directory):
        try:
            if now - path.stat().st_mtime > UPLOAD_TTL_SECONDS:
                task = UPLOAD_CLEANUP_TASKS.pop(path, None)
                if task:
                    task.cancel()
                path.unlink(missing_ok=True)
            else:
                retained.append(path)
        except OSError:
            continue
    return retained


async def _expire_upload(path: Path) -> None:
    try:
        await asyncio.sleep(UPLOAD_TTL_SECONDS)
        async with UPLOAD_LOCK:
            if path.exists() and time.time() - path.stat().st_mtime >= UPLOAD_TTL_SECONDS:
                path.unlink(missing_ok=True)
    except (OSError, asyncio.CancelledError):
        return


async def upload_file(request: Request) -> JSONResponse:
    filename = Path(unquote(request.headers.get("x-upload-filename", "")).replace("\\", "/")).name
    extension = Path(filename).suffix.lower()
    if not filename or extension not in dq_mcp.SUPPORTED_EXTENSIONS:
        return JSONResponse({"detail": "Use a supported data file: avro, csv, json, parquet, txt, xls, or xlsx."}, status_code=400)
    if request.headers.get("content-type", "").split(";", 1)[0].lower() != "application/octet-stream":
        return JSONResponse({"detail": "Upload the file as application/octet-stream."}, status_code=415)
    try:
        content_length = int(request.headers.get("content-length", "0"))
    except ValueError:
        return JSONResponse({"detail": "Invalid content length."}, status_code=400)
    if content_length > dq_mcp.MAX_FILE_BYTES:
        return JSONResponse({"detail": "File exceeds the 10 MiB upload limit."}, status_code=413)

    directory = dq_mcp.upload_directory()
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        async with UPLOAD_LOCK:
            existing = _remove_expired_uploads(directory)
            used = sum(path.stat().st_size for path in existing)
            if len(existing) >= UPLOAD_COUNT_LIMIT or used >= UPLOAD_STORAGE_LIMIT:
                return JSONResponse({"detail": "Temporary MCP upload storage is full. Remove an attachment and retry."}, status_code=413)
            upload_id = uuid.uuid4().hex
            target = directory / f"{upload_id}{extension}"
            size = 0
            with target.open("xb") as destination:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > dq_mcp.MAX_FILE_BYTES or used + size > UPLOAD_STORAGE_LIMIT:
                        target.unlink(missing_ok=True)
                        return JSONResponse({"detail": "File exceeds the temporary MCP upload limit."}, status_code=413)
                    destination.write(chunk)
            if size == 0 or (content_length and size != content_length):
                target.unlink(missing_ok=True)
                return JSONResponse({"detail": "Upload was empty or incomplete."}, status_code=400)
    except OSError:
        return JSONResponse({"detail": "Temporary MCP upload storage is unavailable."}, status_code=503)

    cleanup_task = asyncio.create_task(_expire_upload(target))
    UPLOAD_CLEANUP_TASKS[target] = cleanup_task
    cleanup_task.add_done_callback(lambda completed: UPLOAD_CLEANUP_TASKS.pop(target, None))

    return JSONResponse({
        "upload_id": upload_id,
        "file_path": f"uploads/{upload_id}{extension}",
        "filename": filename,
        "size": size,
    })


async def delete_upload(request: Request) -> JSONResponse:
    upload_id = request.path_params["upload_id"]
    if not re.fullmatch(r"[a-f0-9]{32}", upload_id):
        return JSONResponse({"detail": "Upload not found."}, status_code=404)
    directory = dq_mcp.upload_directory()
    async with UPLOAD_LOCK:
        matches = list(directory.glob(f"{upload_id}.*")) if directory.exists() else []
        if not matches:
            return JSONResponse({"detail": "Upload not found or already expired."}, status_code=404)
        for path in matches:
            if path.is_file() and re.fullmatch(r"[a-f0-9]{32}\.[a-z0-9]+", path.name):
                task = UPLOAD_CLEANUP_TASKS.pop(path, None)
                if task:
                    task.cancel()
                path.unlink(missing_ok=True)
    return JSONResponse({"deleted": True})


class AuthenticatedMCP:
    def __init__(self, app: ASGIApp, api_key: str, allowed_hosts: list[str], allowed_origins: list[str]):
        self.app = app
        self.api_key = api_key.encode("utf-8")
        self.allowed_hosts = allowed_hosts
        self.allowed_origins = allowed_origins

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            if scope["path"] == "/health" and scope["method"] == "GET":
                await JSONResponse({"status": "ok"})(scope, receive, send)
                return
            headers = Headers(scope=scope)
            supplied = headers.get("x-api-key", "")
            if not supplied:
                authorization = headers.get("authorization", "")
                scheme, _, token = authorization.partition(" ")
                if scheme.lower() == "bearer":
                    supplied = token
            if not hmac.compare_digest(supplied.encode("utf-8"), self.api_key):
                await JSONResponse(
                    {"error": "Invalid or missing MCP API key"}, status_code=401
                )(scope, receive, send)
                return
            if scope["path"] == "/upload" or scope["path"].startswith("/upload/"):
                host = headers.get("host", "").lower()
                if not any(fnmatch.fnmatchcase(host, allowed.lower()) for allowed in self.allowed_hosts):
                    await JSONResponse({"error": "Invalid Host header"}, status_code=421)(scope, receive, send)
                    return
                origin = headers.get("origin", "")
                if origin and self.allowed_origins and not any(fnmatch.fnmatchcase(origin, allowed) for allowed in self.allowed_origins):
                    await JSONResponse({"error": "Invalid Origin header"}, status_code=403)(scope, receive, send)
                    return
        await self.app(scope, receive, send)


def create_app() -> ASGIApp:
    """Create a stateless HTTP MCP endpoint; fail closed without a dedicated key."""
    api_key = os.getenv("PII_SCANNER_MCP_KEY", "").strip()
    if len(api_key) < 32:
        raise RuntimeError("PII_SCANNER_MCP_KEY must contain at least 32 characters.")
    allowed_hosts = os.getenv("PII_SCANNER_MCP_ALLOWED_HOSTS", "127.0.0.1:*,localhost:*,testserver")
    allowed_origins = os.getenv("PII_SCANNER_MCP_ALLOWED_ORIGINS", "")
    host_patterns = [host.strip() for host in allowed_hosts.split(",") if host.strip()]
    origin_patterns = [origin.strip() for origin in allowed_origins.split(",") if origin.strip()]
    server = FastMCP(
        "PII and DQ Scanner",
        instructions=dq_mcp.mcp.instructions,
        stateless_http=True,
        json_response=True,
        max_request_body_size=1024 * 1024,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=host_patterns,
            allowed_origins=origin_patterns,
        ),
    )
    for operation in (
        dq_mcp.check_service_health, dq_mcp.validate_records, dq_mcp.validate_file,
        dq_mcp.scan_records, dq_mcp.scan_text, dq_mcp.scan_file,
        dq_mcp.analyze_records, dq_mcp.analyze_file, dq_mcp.remediate_file,
    ):
        server.add_tool(
            operation,
            annotations=ToolAnnotations(
                readOnlyHint=operation is not dq_mcp.remediate_file,
                destructiveHint=False,
                idempotentHint=operation not in {dq_mcp.analyze_file, dq_mcp.analyze_records},
                openWorldHint=True,
            ),
        )
    mcp_app = server.streamable_http_app()
    mcp_app.routes.extend([
        Route("/upload", upload_file, methods=["POST"]),
        Route("/upload/{upload_id}", delete_upload, methods=["DELETE"]),
    ])
    return AuthenticatedMCP(mcp_app, api_key, host_patterns, origin_patterns)