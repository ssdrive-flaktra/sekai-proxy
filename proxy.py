import base64
import json
import logging
import os
import re
from contextlib import asynccontextmanager
from typing import Any

import httpx
import msgpack
from Crypto.Cipher import AES
from fastapi import FastAPI, Request
from starlette.background import BackgroundTask
from starlette.responses import JSONResponse, Response, StreamingResponse


KEY = bytes.fromhex("df384214b29a3adfbf1bd9ee5b16f884")
IV = bytes.fromhex("7e856c907987f8aec6afc0c54738fc7e")
BLOCK_SIZE = AES.block_size

PUBLIC_API_DOMAIN = os.getenv(
    "PUBLIC_API_DOMAIN", "n-production-game-api.example.com"
).removeprefix("https://").removeprefix("http://").rstrip("/")
UPSTREAM_TIMEOUT = float(os.getenv("UPSTREAM_TIMEOUT", "60"))
MAX_LOG_BYTES = int(os.getenv("MAX_LOG_BYTES", str(2 * 1024 * 1024)))
LOG_FILE = os.getenv("LOG_FILE", "")

PUBLIC_TO_UPSTREAM = {
    "game-version.perditum.com": ("game-version.sekai-en.com", True, "version"),
    "n-production-game-api.perditum.com": (
        "n-production-game-api.sekai-en.com",
        True,
        "api",
    ),
    "n-production-web.perditum.com": (
        "n-production-web.sekai-en.com",
        False,
        "web",
    ),
    "assetbundle-api.perditum.com": (
        "assetbundle-api.sekai-en.com",
        True,
        "asset-api",
    ),
}

ASSET_BUNDLE_RE = re.compile(
    r"^n-(?P<profile>[^.]+)-(?P<hash>[^.]+)\.assetbundle\.perditum\.com$"
)
ASSET_INFO_RE = re.compile(
    r"^n-(?P<profile>[^.]+)-(?P<hash>[^.]+)\.assetbundle-info\.perditum\.com$"
)

HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}

def configure_logging() -> logging.Logger:
    handlers: list[logging.Handler] = [logging.StreamHandler()]
    if LOG_FILE:
        handlers.append(logging.FileHandler(LOG_FILE, encoding="utf-8"))
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=handlers,
    )
    return logging.getLogger("sekai-proxy")


logger = configure_logging()
client: httpx.AsyncClient | None = None


def pkcs7_pad(data: bytes) -> bytes:
    length = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([length]) * length


def pkcs7_unpad(data: bytes) -> bytes:
    if not data or len(data) % BLOCK_SIZE:
        raise ValueError("ciphertext did not decrypt to aligned data")
    length = data[-1]
    if length < 1 or length > BLOCK_SIZE or data[-length:] != bytes([length]) * length:
        raise ValueError("invalid padding")
    return data[:-length]


def decrypt_payload(data: bytes) -> Any:
    if not data or len(data) % BLOCK_SIZE:
        raise ValueError("encrypted payload length is not a multiple of 16")
    plain = AES.new(KEY, AES.MODE_CBC, IV).decrypt(data)
    return msgpack.unpackb(pkcs7_unpad(plain), raw=False, strict_map_key=False)


def encrypt_payload(value: Any) -> bytes:
    packed = msgpack.packb(value, use_bin_type=True, use_single_float=True)
    return AES.new(KEY, AES.MODE_CBC, IV).encrypt(pkcs7_pad(packed))

def json_default(value: Any) -> Any:
    if isinstance(value, bytes):
        if len(value) <= 128:
            return {"$bytesBase64": base64.b64encode(value).decode("ascii")}
        return {"$bytesLength": len(value), "$bytesPrefix": value[:64].hex()}
    return repr(value)


def log_plaintext(direction: str, request_id: str, value: Any) -> None:
    rendered = json.dumps(
        value,
        ensure_ascii=False,
        indent=2,
        default=json_default,
    )
    if len(rendered.encode("utf-8")) > MAX_LOG_BYTES:
        logger.info(
            "%s %s decrypted payload not logged",
            request_id,
            direction,
        )
        return
    logger.info("%s %s decrypted payload:\n%s", request_id, direction, rendered)


def host_without_port(value: str) -> str:
    return value.split(",", 1)[0].strip().split(":", 1)[0].lower()


def incoming_host(request: Request) -> str:
    return host_without_port(
        request.headers.get("x-forwarded-host") or request.headers.get("host", "")
    )


def resolve_upstream(public_host: str) -> tuple[str, bool, str] | None:
    exact = PUBLIC_TO_UPSTREAM.get(public_host)
    if exact:
        return exact

    match = ASSET_INFO_RE.match(public_host)
    if match:
        upstream = (
            f"n-{match.group('profile')}-{match.group('hash')}"
            "-assetbundle-info.sekai-en.com"
        )
        return upstream, True, "asset-info"

    match = ASSET_BUNDLE_RE.match(public_host)
    if match:
        upstream = (
            f"n-{match.group('profile')}-{match.group('hash')}"
            "-assetbundle.sekai-en.com"
        )
        return upstream, False, "asset-bundle"

    return None


def forwarded_request_headers(request: Request, upstream_host: str, inspect: bool) -> dict[str, str]:
    headers = {
        name: value
        for name, value in request.headers.items()
        if name.lower() not in HOP_BY_HOP_HEADERS
        and name.lower() not in {"host", "content-length", "x-forwarded-host"}
    }
    headers["host"] = upstream_host
    if inspect:
        headers["accept-encoding"] = "identity"
    return headers


def forwarded_response_headers(response: httpx.Response, decoded: bool) -> dict[str, str]:
    blocked = HOP_BY_HOP_HEADERS | {"content-length"}
    if decoded:
        blocked.add("content-encoding")
    return {
        name: value
        for name, value in response.headers.items()
        if name.lower() not in blocked
    }


def is_encrypted_content(content_type: str, body: bytes) -> bool:
    return (
        "application/octet-stream" in content_type.lower()
        and bool(body)
        and len(body) % BLOCK_SIZE == 0
    )


async def upstream_body_iterator(response: httpx.Response):
    if response.is_stream_consumed:
        yield response.content
        return
    async for chunk in response.aiter_raw():
        yield chunk


@asynccontextmanager
async def lifespan(_: FastAPI):
    global client
    client = httpx.AsyncClient(
        timeout=httpx.Timeout(UPSTREAM_TIMEOUT),
        follow_redirects=False,
        verify=True,
    )
    logger.info("proxy ready")
    try:
        yield
    finally:
        await client.aclose()
        client = None


app = FastAPI(docs_url=None, redoc_url=None, lifespan=lifespan)

@app.api_route(
    "/{path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
)
async def proxy(request: Request, path: str) -> Response:
    public_host = incoming_host(request)
    target = resolve_upstream(public_host)
    if target is None:
        logger.warning("unknown host: %s", public_host or "<missing>")
        return JSONResponse({"error": "not found"}, status_code=404)

    upstream_host, inspect, service = target
    query = request.url.query
    upstream_url = f"https://{upstream_host}/{path}"
    if query:
        upstream_url += f"?{query}"

    body = await request.body()
    request_id = request.headers.get("x-request-id", "-")
    logger.info(
        "%s %s %s host=%s upstream=%s service=%s request_bytes=%d",
        request_id,
        request.method,
        request.url.path,
        public_host,
        upstream_host,
        service,
        len(body),
    )

    content_type = request.headers.get("content-type", "")
    if inspect and is_encrypted_content(content_type, body):
        try:
            log_plaintext("request", request_id, decrypt_payload(body))
        except Exception as exc:
            logger.warning("%s request decryption failed: %s", request_id, exc)

    assert client is not None
    headers = forwarded_request_headers(request, upstream_host, inspect)

    if not inspect:
        upstream_request = client.build_request(
            request.method,
            upstream_url,
            headers=headers,
            content=body,
        )
        try:
            upstream_response = await client.send(upstream_request, stream=True)
        except httpx.HTTPError as exc:
            logger.error("%s upstream streaming request failed: %s", request_id, exc)
            return JSONResponse({"error": "upstream unavailable"}, status_code=502)
        logger.info(
            "%s upstream response status=%d service=%s streaming=true",
            request_id,
            upstream_response.status_code,
            service,
        )
        return StreamingResponse(
            upstream_body_iterator(upstream_response),
            status_code=upstream_response.status_code,
            headers=forwarded_response_headers(upstream_response, decoded=False),
            background=BackgroundTask(upstream_response.aclose),
        )

    try:
        upstream_response = await client.request(
            request.method,
            upstream_url,
            headers=headers,
            content=body,
        )
    except httpx.HTTPError as exc:
        logger.error("%s upstream request failed: %s", request_id, exc)
        return Response(
            content=encrypt_payload(
                {
                    "httpStatus": 502,
                    "errorCode": "upstream_unavailable",
                    "errorMessage": "",
                }
            ),
            status_code=502,
            media_type="application/octet-stream",
        )
    response_body = upstream_response.content
    response_content_type = upstream_response.headers.get("content-type", "")
    logger.info(
        "%s upstream response status=%d service=%s response_bytes=%d",
        request_id,
        upstream_response.status_code,
        service,
        len(response_body),
    )

    if is_encrypted_content(response_content_type, response_body):
        try:
            decoded = decrypt_payload(response_body)
            log_plaintext("response", request_id, decoded)

            if service == "version" and upstream_response.status_code == 200:
                if not isinstance(decoded, dict):
                    raise ValueError("version response was not a map")
                original_domain = decoded.get("domain")
                decoded["domain"] = PUBLIC_API_DOMAIN
                response_body = encrypt_payload(decoded)
                logger.info(
                    "%s rewrote version domain %r -> %r",
                    request_id,
                    original_domain,
                    PUBLIC_API_DOMAIN,
                )
        except Exception as exc:
            logger.warning("%s response decryption/rewrite failed: %s", request_id, exc)

    return Response(
        content=response_body,
        status_code=upstream_response.status_code,
        headers=forwarded_response_headers(upstream_response, decoded=True),
        media_type=None,
    )