"""Bounded access to explicitly exposed Console resources."""

import asyncio
import json
import re
from urllib.parse import unquote, urlencode

import httpx

from .catalog import OPERATIONS, ROUTES
from .client import ArcanaError, MAX_RESPONSE, MEDIA_TYPE

DISCOVERY = {
    "/restconf/data/arcana-console:plugins",
    "/restconf/data/arcana-console:update",
    "/restconf/data/arcana-console:cluster",
    "/api/health", "/restconf", "/restconf/yang-library-version",
    "/restconf/operations", "/restconf/data/ietf-yang-library:yang-library",
    "/restconf/data/ietf-yang-schema-mount:schema-mounts",
    "/restconf/data/ietf-restconf-monitoring:restconf-state",
}
PRIVATE = re.compile(
    r"password|passwd|credential|secret|token|cookie|authorization|private[-_]?key|"
    r"preshared|pre-shared|keypair|dataset-key|passphrase|developer-mode|run-test-profile",
    re.I,
)
QUERY = {"fields", "depth", "content", "with-defaults", "insert", "point",
         "filter", "start-time", "stop-time", "offset", "limit", "direction",
         "sort-by", "where", "sublist-limit"}
STREAMS = {"api_restconf_stream", "api_restconf_subscription",
           "api_restconf_fleet_stream", "api_restconf_page_stream"}


def invalid():
    return ArcanaError("invalid_argument", "Invalid Console request or resource path.")


def route(path):
    if (len(path) > 2048 or not re.fullmatch(r"/[a-zA-Z0-9_~.,:@=+%-]+(?:/[a-zA-Z0-9_~.,:@=+%-]+)*", path)
            or re.search(r"%(?![0-9a-fA-F]{2})", path)):
        raise invalid()
    try:
        decoded = unquote(path, errors="strict")
    except UnicodeError:
        raise invalid() from None
    if (any(p in (".", "..") for p in decoded.split("/"))
            or decoded.count("/") != path.count("/")
            or re.search(r"%[0-7][0-9a-fA-F]", path.replace("%20", ""))
            or re.search(r"[\\%?#\x00-\x1f\x7f]", decoded)):
        raise invalid()
    for pattern, handler, methods in ROUTES:
        if (re.fullmatch(pattern, path) if pattern.startswith("^") else path == pattern):
            return handler, methods
    raise invalid()


def restricted(path):
    return bool(PRIVATE.search(unquote(path)) or re.search(
        r"arcana-jobs:submit|/api/(?!health$)|^/plugins/|/(shared-)?store$|"
        r"arcana-console:(settings|users|ca)(/|$)|/(export-)?configuration$", unquote(path)
    ))


def catalog(search, offset, limit, rules):
    rows = [{"path": p, "handler": h, "methods": m} for p, h, m in ROUTES]
    rows.extend({"operation": op, "model": f"/yang/{module}.json"} for op, module in OPERATIONS)
    matches = [r for r in rows if search.casefold() in str(r).casefold()]
    return {"total": len(matches), "items": matches[offset:offset + limit],
            "discovery": sorted(DISCOVERY), "grants": list(rules)}


def sensitive(value):
    if isinstance(value, dict):
        # RESTCONF advertises RPC names as YANG empty leaves ([null]).
        return any((PRIVATE.search(k) and v != [None]) or sensitive(v)
                   for k, v in value.items())
    if isinstance(value, list):
        return any(map(sensitive, value))
    return isinstance(value, str) and ("PRIVATE KEY-----" in value or "Bearer " in value)


def decode(data):
    try:
        value = json.loads(data)
        if sensitive(value):
            raise ArcanaError("restricted", "Sensitive response withheld.")
        return value
    except (ValueError, RecursionError):
        raise ArcanaError("invalid_response", "Invalid Console JSON.") from None


async def sample(response, count):
    events, data, size = [], [], 0
    # Count bytes before framing so a peer cannot buffer an unbounded line.
    buffer = b""
    metadata = {}
    try:
        async with asyncio.timeout(10):
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > MAX_RESPONSE:
                    raise ArcanaError("response_limit", "Console stream too large.")
                *lines, buffer = (buffer + chunk).split(b"\n")
                for line in lines:
                    line = line.rstrip(b"\r")
                    if line.startswith(b"data:"):
                        data.append(line[5:].lstrip(b" "))
                    elif line.startswith((b"event:", b"id:")):
                        key, value = line.split(b":", 1)
                        metadata[key.decode()] = value.strip().decode("utf8", "replace")
                    elif not line and data:
                        events.append({**metadata, "data": decode(b"\n".join(data))})
                        metadata.clear()
                        data.clear()
                        if len(events) == count:
                            return {"events": events, "timed_out": False}
    except TimeoutError:
        return {"events": events, "timed_out": True}
    return {"events": events, "timed_out": False}


async def request(client, rules, method, path, query=None, body=None, etag=None,
                  yang_patch=False, events=0, with_origin=False):
    handler, methods = route(path)
    write = method not in ("GET", "OPTIONS")
    public = method == "GET" and (path in DISCOVERY or handler == "api_yang_module")
    if (method not in methods or restricted(path)
            or not (public or f"{method} {path}" in rules)):
        raise ArcanaError("restricted", "This method and path are not enabled.")
    if bool(events) != (handler in STREAMS) or not 0 <= events <= 50:
        raise invalid()
    if query and (set(query) - QUERY or len(str(query)) > 4096 or sensitive(query)):
        raise invalid()
    if with_origin and (method != "GET" or not path.startswith(
            "/restconf/ds/ietf-datastores:operational/")):
        raise invalid()
    # The Console distinguishes a valueless flag from with-origin=.
    params = urlencode(query or {})
    if with_origin:
        params = (params + "&" if params else "") + "with-origin"
    url = client._base + path + ("?" + params if params else "")
    if etag and not re.fullmatch(r'(?:W/)?"[!#-~]{1,256}"|\*', etag):
        raise invalid()
    headers = {"Accept": "text/event-stream" if events else MEDIA_TYPE + ", application/json"}
    if etag:
        headers["If-Match" if write else "If-None-Match"] = etag
    if yang_patch and (method != "PATCH" or not body or "ietf-yang-patch:yang-patch" not in body):
        raise invalid()
    if body is not None:
        if method not in ("POST", "PATCH", "PUT") or sensitive(body) or len(json.dumps(body)) > MAX_RESPONSE:
            raise invalid()
        headers["Content-Type"] = "application/yang-patch+json" if yang_patch else MEDIA_TYPE
    try:
        async with asyncio.timeout(30):
            async with client._http.stream(method, url,
                                           headers=headers, json=body) as response:
                status = response.status_code
                if status not in (200, 201, 202, 204, 304):
                    if write and status >= 500:
                        raise ArcanaError("outcome_unknown", "Check Console before retrying.", status)
                    raise ArcanaError("console_http_error", f"Console returned HTTP {status}.", status)
                result = {"status": status, "headers": {
                    k: response.headers[k] for k in ("allow", "accept-patch", "etag", "last-modified")
                    if k in response.headers}}
                if status in (204, 304):
                    return result
                media = response.headers.get("content-type", "").split(";")[0].strip()
                if events and media == "text/event-stream":
                    return {**result, **await sample(response, events)}
                data = bytearray()
                async for chunk in response.aiter_bytes():
                    if len(data) + len(chunk) > MAX_RESPONSE:
                        raise ArcanaError("response_limit", "Console response too large.")
                    data.extend(chunk)
                if data:
                    if events or not (media.endswith("+json") or media == "application/json"):
                        raise ArcanaError("invalid_response", "Expected Console JSON.")
                    result["data"] = decode(data)
                return result
    except (TimeoutError, httpx.RequestError):
        if write:
            raise ArcanaError("outcome_unknown", "Check Console before retrying.") from None
        raise ArcanaError("unavailable", "Console request failed.") from None
