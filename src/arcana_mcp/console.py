"""Bounded access to Console resources under the adapter policy."""

import asyncio
import json
import re
from urllib.parse import unquote, urlencode

import httpx

from .catalog import JOB_FIELDS, JOB_KINDS, MODULES, NODES, OPERATIONS, ROUTES
from .client import ArcanaError, MAX_RESPONSE, MEDIA_TYPE, TEST_FEATURE

READ_METHODS = ("GET", "OPTIONS")
ACTION_PREFIXES = ("/restconf/data/", "/restconf/operations/",
                   "/restconf/ds/ietf-datastores:operational/")
ACTION_GRANT_PREFIXES = tuple("POST " + prefix for prefix in ACTION_PREFIXES)
RESTCONF_EDIT_HANDLERS = {
    "api_restconf_data", "api_restconf_ds", "api_restconf_operations", "api_l3nm"
}
ERROR_TAG = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{0,63}")
DISCOVERY = {
    "/restconf/data/arcana-console:plugins",
    "/restconf/data/arcana-console:update",
    "/restconf/data/arcana-console:cluster",
    "/.well-known/host-meta", "/.well-known/assetlinks.json",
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
HANDLER_QUERY = {
    "api_notifications": {"after"},
    "api_restconf_page_stream": {"fleet", "sub"},
    "api_sdwan_plan": {"edges"},
    "api_sdwan_record": {"swvc", "policy", "since", "jail", "edge"},
    "api_sdwan_audit": {"q"},
    "api_sdwan_sen": {"q"},
    "api_sdwan_san": {"q"},
    "api_update_notes": {"component", "from", "to"},
    "api_update": {"fresh"},
}
HOST_READS = {"api_watch", "api_pending_commit", "api_notifications"}
SUBSCRIPTION = re.compile(
    r"/restconf/data/arcana-fleet:fleet(?:/host=[0-9a-f]{1,8})?/"
    r"ietf-subscribed-notifications:establish-subscription"
)
NATIVE_JOB_RPC = re.compile(
    r"/restconf/data/arcana-fleet:fleet/host=[0-9a-f]{1,8}/arcana-jobs:(submit|dry-run)"
)
MOUNTED_JOB_ACTION = re.compile(
    r"/arcana-jobs:jobs/(?:arcana-jobs:)?job=[^/]+/"
    r"(?:arcana-jobs:)?(?:read|confirm|cancel)(?:=[^/]*)?$"
)
STREAMS = {"api_restconf_stream", "api_restconf_subscription",
           "api_restconf_fleet_stream", "api_restconf_page_stream"}


def invalid():
    return ArcanaError("invalid_argument", "Invalid Console request or resource path.")


def route(path, method=None):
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
    known = False
    for pattern, handler, methods in ROUTES:
        if not (re.fullmatch(pattern, path) if pattern.startswith("^") else path == pattern):
            continue
        if method is None or method in methods:
            return handler, methods
        known = True
    if known:
        raise ArcanaError("restricted", "This method and path are not enabled.")
    raise invalid()


def restricted(path, method=None):
    if method == "GET" and re.fullmatch(
        r"/restconf/data/arcana-console:hosts/host=[0-9a-f]{1,16}/configuration", path
    ):
        return False
    decoded = unquote(path)
    return bool(PRIVATE.search(decoded) or re.search(
        r"(?:arcana-jobs:|/restconf/operations/)(?:job-)?(?:submit|dry-run)(?:/|=|$)|"
        r"/api/(?!health$)|^/plugins/|/(shared-)?store$|"
        r"arcana-console:(settings|users|ca)(/|$)|/(export-)?configuration$", decoded
    ))


def action_body(path, inputs):
    """Match the Console UI's module_of(), excluding namespaces in list keys."""
    if not path.startswith(ACTION_PREFIXES):
        raise invalid()
    for component in reversed(path.split("/")):
        node = component.partition("=")[0]
        if ":" in node:
            module = node.partition(":")[0]
            if not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9.-]*", module):
                raise invalid()
            return {module + ":input": inputs or {}}
    raise invalid()


def default_read(path, handler):
    return path in DISCOVERY or handler == "api_yang_module" or handler in HOST_READS


def catalog(search, offset, limit, rules):
    rows = []
    for pattern, handler, methods in ROUTES:
        row = {
            "path": pattern, "handler": handler, "methods": methods,
            "method_access": {method: "read" if method in READ_METHODS else "write"
                              for method in methods},
        }
        if handler in HANDLER_QUERY:
            row["query"] = sorted(HANDLER_QUERY[handler])
        if "GET" in methods and default_read(pattern, handler):
            row["default_read"] = True
        if handler in STREAMS:
            row["tool"] = "console_events"
        if handler in RESTCONF_EDIT_HANDLERS:
            row["write_query"] = ["arcana-accept"]
        rows.append(row)
    for path, exact, read, write, tenant, access in NODES:
        rows.append({"node": path, "exact": exact, "read_role": read,
                     "write_role": write, "tenant": tenant, "api_access": access,
                     "interactive_write": access != "write",
                     "adapter_restricted": restricted(path)})
    rows.extend({"operation": op, "model": f"/yang/{module}.json"} for op, module in OPERATIONS)
    rows.extend({"module": name, "model": f"/yang/{name}.json"} for name in MODULES)
    for spec in JOB_KINDS:
        item = {
            "job_kind": spec["kind"],
            "title": spec["title"],
            "workflow_fields": {"needs": spec["needs"], "uses": spec["uses"]},
            "workflow_values": spec["values"],
            "destructive_when": spec["destroys"],
        }
        if "host" in spec:
            item["host"] = spec["host"]
        rows.append(item)
    for spec in JOB_FIELDS:
        field = spec["field"]
        rows.append({"workflow_field": field, "change_field": field.replace("_", "-"),
                     **{key: value for key, value in spec.items() if key != "field"}})
    matches = [r for r in rows if search.casefold() in str(r).casefold()]
    return {**page(matches, offset, limit),
            "discovery": sorted(DISCOVERY),
            "grants": list(rules) if rules is not None else None}


def sensitive(value, *, request_body=False):
    if isinstance(value, dict):
        # RESTCONF advertises RPC names as YANG empty leaves ([null]).
        return any(
            (PRIVATE.search(key) and item != [None])
            or (request_body and key.rpartition(":")[2] == "kind" and item == TEST_FEATURE)
            or sensitive(item, request_body=request_body)
            for key, item in value.items()
        )
    if isinstance(value, list):
        return any(sensitive(item, request_body=request_body) for item in value)
    return isinstance(value, str) and ("PRIVATE KEY-----" in value or "Bearer " in value)


def configuration_inventory(value):
    """Project only the format-1 manifest. Never return file contents or raw bundles."""
    key = "arcana-console:configuration"
    bundle = value.get(key) if isinstance(value, dict) else None
    if not isinstance(bundle, dict) or bundle.get("ok") is not True:
        raise ValueError
    bundle = bundle.get("data")
    if not isinstance(bundle, dict) or bundle.get("arcana") != "host" or bundle.get("format") != 1:
        raise ValueError
    result = {"format": 1}
    for group, fields in (("files", ("path", "mode", "owner", "group")),
                          ("packages", ("name", "origin", "version"))):
        rows = bundle.get(group)
        if not isinstance(rows, list):
            raise ValueError
        result[group] = []
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get(fields[0]), str):
                raise ValueError
            result[group].append({k: row[k] for k in fields if isinstance(row.get(k), str)})
    return {key: result}


def decode(data, *, inventory=False, subscription=False):
    try:
        value = json.loads(data)
        if inventory:
            value = configuration_inventory(value)
        if subscription and isinstance(value, dict) and type(value.get("token")) is bool:
            state = value.pop("token")
            if sensitive(value):
                raise ArcanaError("restricted", "Sensitive response withheld.")
            value["token_configured"] = state
            return value
        if sensitive(value):
            raise ArcanaError("restricted", "Sensitive response withheld.")
        return value
    except (ValueError, RecursionError):
        raise ArcanaError("invalid_response", "Invalid Console JSON.") from None


async def sample(response, count):
    events, data, size = [], [], 0
    # Count bytes before framing so a peer cannot buffer an unbounded line.
    buffer = bytearray()
    metadata = {}
    try:
        async with asyncio.timeout(10):
            async for chunk in response.aiter_bytes():
                size += len(chunk)
                if size > MAX_RESPONSE:
                    raise ArcanaError("response_limit", "Console stream too large.")
                buffer.extend(chunk)
                if b"\n" not in chunk:
                    continue
                *lines, buffer = buffer.split(b"\n")
                for line in lines:
                    line = line.rstrip(b"\r")
                    if line.startswith(b"data:"):
                        data.append(line[5:].lstrip(b" "))
                    elif line.startswith((b"event:", b"id:")):
                        key, value = line.split(b":", 1)
                        text = value.strip().decode("utf8", "replace")
                        if sensitive(text):
                            raise ArcanaError("restricted", "Sensitive event metadata withheld.")
                        metadata[key.decode()] = text
                    elif not line and data:
                        events.append({**metadata, "data": decode(b"\n".join(data))})
                        data.clear()
                        if len(events) == count:
                            return {"events": events, "timed_out": False}
                    if not line:
                        metadata.clear()
    except TimeoutError:
        return {"events": events, "timed_out": True}
    return {"events": events, "timed_out": False}


def valid_error_tag(tag):
    return isinstance(tag, str) and ERROR_TAG.fullmatch(tag) and not PRIVATE.search(tag)


async def refusal_tags(response):
    media = response.headers.get("content-type", "").partition(";")[0].strip()
    if media not in (MEDIA_TYPE, "application/json"):
        return []
    data = bytearray()
    try:
        async with asyncio.timeout(1):
            async for chunk in response.aiter_bytes():
                if len(data) + len(chunk) > 16 * 1024:
                    return []
                data.extend(chunk)
        document = json.loads(data)
    except (ValueError, RecursionError, TimeoutError, httpx.RequestError):
        return []
    container = document.get("ietf-restconf:errors") if isinstance(document, dict) else None
    entries = container.get("error") if isinstance(container, dict) else None
    if not isinstance(entries, list):
        return []
    return list(dict.fromkeys(
        row[key] for row in entries[:8] if isinstance(row, dict)
        for key in ("error-tag", "error-app-tag") if valid_error_tag(row.get(key))
    ))


async def request(client, rules, method, path, query=None, body=None, etag=None,
                  yang_patch=False, events=0, with_origin=False, last_event_id=None,
                  *, job_rpc=False):
    handler, _ = route(path, method)
    write = method not in READ_METHODS
    public = method == "GET" and default_read(path, handler)
    if ((job_rpc and (method != "POST" or not NATIVE_JOB_RPC.fullmatch(path)))
            or (not job_rpc and restricted(path, method))
            or not (rules is None or public or f"{method} {path}" in rules)):
        raise ArcanaError("restricted", "This method and path are not enabled.")
    if rules is None and method == "POST" and MOUNTED_JOB_ACTION.search(unquote(path)):
        raise ArcanaError("restricted", "Use a typed tool for this mounted job action.")
    if bool(events) != (handler in STREAMS) or not 0 <= events <= 50:
        raise invalid()
    allowed = HANDLER_QUERY.get(handler, QUERY)
    if write and handler in RESTCONF_EDIT_HANDLERS:
        allowed = allowed | {"arcana-accept"}
    if query and (set(query) - allowed or len(str(query)) > 4096 or sensitive(query)):
        raise invalid()
    if handler == "api_notifications" and query and not re.fullmatch(r"[0-9]{1,20}", query["after"]):
        raise invalid()
    if with_origin and (method != "GET" or not path.startswith(
            "/restconf/ds/ietf-datastores:operational/")):
        raise invalid()
    # The Console distinguishes a valueless flag from with-origin=.
    args = dict(query or {})
    accept = args.pop("arcana-accept", None)
    params = urlencode(args)
    if accept is not None:
        tags = accept.split(",")
        if len(tags) > 8 or not all(map(valid_error_tag, tags)):
            raise invalid()
        # The RESTCONF parser uses literal commas in acknowledgements.
        encoded = urlencode({"arcana-accept": accept}, safe=",")
        params = f"{params}&{encoded}" if params else encoded
    if with_origin:
        params = (params + "&" if params else "") + "with-origin"
    url = client._base + path + ("?" + params if params else "")
    if etag and not re.fullmatch(r'(?:W/)?"[!#-~]{1,256}"|\*', etag):
        raise invalid()
    headers = {"Accept": "text/event-stream" if events else MEDIA_TYPE + ", application/json"}
    if handler == "api_host_meta":
        headers["Accept"] = "application/xrd+xml"
    if last_event_id is not None:
        pattern = (r"(?:fleet|sub-[0-9]+)(?:@[0-9:.TZ+-]{1,39})?"
                   if handler == "api_restconf_page_stream" else r"[0-9:.TZ+-]{1,39}")
        parts = last_event_id.split(";") if handler == "api_restconf_page_stream" else [last_event_id]
        if (not events or handler == "api_restconf_subscription" or len(last_event_id) > 2048
                or not all(re.fullmatch(pattern, part) for part in parts)):
            raise invalid()
        headers["Last-Event-ID"] = last_event_id
    if etag:
        headers["If-Match" if write else "If-None-Match"] = etag
    if yang_patch and (method != "PATCH" or not body or "ietf-yang-patch:yang-patch" not in body):
        raise invalid()
    if body is not None:
        if (method not in ("POST", "PATCH", "PUT") or sensitive(body, request_body=True)
                or len(json.dumps(body)) > MAX_RESPONSE):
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
                    tags = await refusal_tags(response) if write and 400 <= status < 500 else []
                    details = f" ({', '.join(tags)})" if tags else ""
                    raise ArcanaError("console_http_error", f"Console returned HTTP {status}{details}.", status)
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
                    if handler == "api_host_meta" and media == "application/xrd+xml":
                        # Only accept the relative discovery link exposed by Arcana.
                        if not re.search(rb"""<Link\s+rel=['"]restconf['"]\s+href=['"]/restconf['"]\s*/>""", data):
                            raise ArcanaError("invalid_response", "Unexpected RESTCONF discovery link.")
                        return {**result, "data": {"restconf": "/restconf"}}
                    if events or not (media.endswith("+json") or media == "application/json"):
                        raise ArcanaError("invalid_response", "Expected Console JSON.")
                    result["data"] = decode(data, inventory=handler == "api_config_export",
                                            subscription=handler == "api_subscription")
                return result
    except (TimeoutError, httpx.RequestError):
        if write:
            raise ArcanaError("outcome_unknown", "Check Console before retrying.") from None
        raise ArcanaError("unavailable", "Console request failed.") from None


async def subscribe(client, rules, path, inputs, count):
    """Consume exactly the new subscription on the configured Console."""
    if not SUBSCRIPTION.fullmatch(path) or not 1 <= count <= 50:
        raise invalid()
    created = await request(client, rules, "POST", path,
                            body={"ietf-subscribed-notifications:input": inputs})
    try:
        number = created["data"]["ietf-subscribed-notifications:output"]["id"]
    except (TypeError, KeyError):
        raise ArcanaError("invalid_response", "Missing subscription ID.") from None
    if type(number) is not int or not 1 <= number <= 0x7fffffff:
        raise ArcanaError("invalid_response", "Invalid subscription ID.")
    # Do not follow a URI from the response or retain this grant after the call.
    target = f"/restconf/subscriptions/{number}"
    return await request(client, ("GET " + target,), "GET", target, events=count)


def schema_nodes(document, search, kind, offset, limit):
    """Page the node tree returned by Arcana's ymodule.c, including augments."""
    def walk(nodes, target=None):
        if not isinstance(nodes, list):
            raise ArcanaError("invalid_response", "Expected a list of schema nodes.")
        for node in nodes:
            if not isinstance(node, dict) or not isinstance(node.get("path"), str):
                raise ArcanaError("invalid_response", "Invalid schema node.")
            if (not kind or node.get("kind") == kind) and search.casefold() in node["path"].casefold():
                item = {k: v for k, v in node.items() if k not in ("children", "cases")}
                if target:
                    item["augment_target"] = target
                yield item
            for field in ("children", "cases"):
                if field in node:
                    yield from walk(node[field], target)

    if not isinstance(document, dict) or not isinstance(document.get("augments", []), list):
        raise ArcanaError("invalid_response", "Invalid YANG model.")
    items = list(walk(document.get("nodes")))
    for augment in document.get("augments", []):
        if not isinstance(augment, dict) or not isinstance(augment.get("target"), str):
            raise ArcanaError("invalid_response", "Invalid YANG augment.")
        items.extend(walk(augment.get("nodes"), augment["target"]))
    return page(items, offset, limit)


def page(items, offset, limit):
    end = offset + limit
    return {"items": items[offset:end], "total": len(items),
            "next_offset": end if end < len(items) else None}
