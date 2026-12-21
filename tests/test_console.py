import httpx
import pytest

from arcana_mcp import console
from arcana_mcp.client import ArcanaClient, ArcanaError
from arcana_mcp.config import Settings, ConfigError
from arcana_mcp.server import create_server

BASE = "https://console.invalid"
RESOURCE = "/restconf/data/arcana-console:sdwan/document"


def client(handler):
    return ArcanaClient(BASE, "fixture", transport=httpx.MockTransport(handler))


def test_catalog():
    assert len(console.ROUTES) == 84
    assert console.catalog("job-confirm", 0, 1, ())["items"][0]["model"].endswith(".json")
    assert console.catalog("", 0, 5, ())["total"] == 84 + len(console.NODES) + len(console.OPERATIONS) + len(console.MODULES) + len(console.JOB_KINDS) + len(console.JOB_FIELDS)
    assert console.route(RESOURCE)[0] == "api_sdwan"
    assert console.route("/restconf/ds/ietf-datastores:running")[0] == "api_restconf_ds"


@pytest.mark.parametrize("path", [
    "//unsafe.invalid", "https://unsafe.invalid", "/restconf/data/..",
    "/restconf/data/%2e%2e", "/restconf/data/a%2Fb", "/restconf/data/a%25",
    "/restconf/data/x?fields=a", "/restconf/data/x#fragment",
    "/api/auth/status", "/restconf/data/arcana-console:settings",
    "/restconf/data/arcana-console:plugins/plugin=llm-agents/store",
])
def test_bad_grants(path):
    with pytest.raises(ConfigError):
        Settings(BASE, "fixture", console_rules=("GET " + path,))


async def test_empty_console_rules_restrict_reads_and_writes():
    server = create_server(Settings(BASE, "fixture", console_rules=()))
    names = {tool.name for tool in await server.list_tools()}
    assert "console_change" not in names
    async with client(lambda req: pytest.fail("unexpected request")) as c:
        with pytest.raises(ArcanaError):
            await console.request(c, (), "GET", RESOURCE)


async def test_custom_policy():
    rule = "PUT " + RESOURCE
    with pytest.raises(ConfigError):
        Settings(BASE, "fixture", transport="streamable-http", console_rules=(rule,))
    with pytest.raises(ConfigError):
        Settings(BASE, "fixture", write_host="abc", write_jail="dev", console_rules=(rule,))
    with pytest.raises(ConfigError):
        Settings(BASE, "fixture", console_rules=("POST /restconf/data/arcana-jobs:submit",))
    settings = Settings.from_env("stdio", {"ARCANA_BASE_URL": BASE, "ARCANA_TOKEN": "fixture",
                                           "ARCANA_MCP_CONSOLE_RULES": rule})
    server = create_server(settings)
    assert "console_change" in {tool.name for tool in await server.list_tools()}
    with pytest.raises(Exception, match="Confirm the exact"):
        await server.call_tool("console_change", {"method": "PUT", "path": RESOURCE, "confirm": ""})


async def test_model_and_conditional_request():
    def handle(req):
        assert req.url.host == "console.invalid"
        assert req.url.params["fields"] == "name;state"
        assert req.headers["if-none-match"] == '"v1"'
        return httpx.Response(304, headers={"ETag": '"v1"', "Set-Cookie": "private"})

    async with client(handle) as c:
        result = await console.request(c, (), "GET", "/yang/arcana-jobs@2026-10-14.json",
                                       {"fields": "name;state"}, etag='"v1"')
        assert result == {"status": 304, "headers": {"etag": '"v1"'}}


@pytest.mark.parametrize("method", ["POST", "PATCH", "DELETE", "PUT", "OPTIONS"])
async def test_change(method):
    path = "/restconf/data/ietf-l3vpn-ntw:l3vpn-ntw"
    def handle(req):
        assert req.method == method
        if method == "PATCH":
            assert req.headers["content-type"] == "application/yang-patch+json"
            assert req.headers["if-match"] == '"v2"'
        return httpx.Response(204)
    async with client(handle) as c:
        result = await console.request(c, (method + " " + path,), method, path,
                                       body={"ietf-yang-patch:yang-patch": {}} if method == "PATCH" else None,
                                       etag='"v2"', yang_patch=method == "PATCH")
        assert result["status"] == 204


async def test_sse():
    path = "/restconf/streams/fleet/json"
    class Stream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b'event: update\r\nid: 1\r\nda'
            yield b'ta: {"n":1}\r\n\r\n'
            pytest.fail("did not stop at count")
    async with client(lambda req: httpx.Response(200, headers={"content-type": "text/event-stream"},
                                                 stream=Stream())) as c:
        result = await console.request(c, ("GET " + path,), "GET", path, events=1)
        assert result["events"] == [{"event": "update", "id": "1", "data": {"n": 1}}]


@pytest.mark.parametrize("status", [200, 302, 403, 500])
async def test_no_private_response_or_redirect(status):
    async with client(lambda req: httpx.Response(status, json={"nested": [{"token": "hidden"}]},
                                                 headers={"location": "https://unsafe.invalid"})) as c:
        with pytest.raises(ArcanaError) as error:
            await console.request(c, (), "GET", "/api/health")
        assert "hidden" not in str(error.value)


async def test_operation_names_are_empty_yang_leaves():
    data = {"ietf-restconf:operations": {"arcana-console:wireguard-keypair": [None]}}
    async with client(lambda req: httpx.Response(200, json=data)) as c:
        result = await console.request(c, (), "GET", "/restconf/operations")
        assert result["data"] == data


async def test_operational_with_origin_is_valueless():
    path = "/restconf/ds/ietf-datastores:operational/arcana-fleet:fleet/host=a9/arcana-host:host"

    def handle(req):
        assert req.url.query == b"fields=hostname%3Brelease&with-origin"
        return httpx.Response(200, json={"arcana-host:host": {}})

    async with client(handle) as c:
        await console.request(c, ("GET " + path,), "GET", path,
                              query={"fields": "hostname;release"}, with_origin=True)
        with pytest.raises(ArcanaError):
            await console.request(c, (), "GET", "/restconf", with_origin=True)


async def test_host_meta_relative_link_only():
    def response(req):
        assert req.headers["accept"] == "application/xrd+xml"
        return httpx.Response(200, headers={"content-type": "application/xrd+xml"},
                              content=b"<XRD><Link rel='restconf' href='/restconf'/></XRD>")
    async with client(response) as c:
        result = await console.request(c, (), "GET", "/.well-known/host-meta")
        assert result["data"] == {"restconf": "/restconf"}


@pytest.mark.parametrize("view", ["notifications", "pending-commit", "watch"])
async def test_host_state(view):
    path = "/restconf/data/arcana-console:hosts/host=a9/" + view
    query = {"after": "3"} if view == "notifications" else None

    def response(req):
        assert req.method == "GET" and dict(req.url.params) == (query or {})
        return httpx.Response(200, json={"arcana-console:" + view: {}})

    async with client(response) as c:
        await console.request(c, (), "GET", path, query=query)
        with pytest.raises(ArcanaError):
            await console.request(c, (), "POST", path.replace(view, "keep-commit"))
        with pytest.raises(ArcanaError):
            await console.request(c, (), "GET", path, query={"after": "-1"})


@pytest.mark.parametrize("page", [False, True])
async def test_stream_replay(page):
    path = "/restconf/streams/" + ("page" if page else "fleet") + "/json"
    cursor = ("fleet@" if page else "") + "2026-12-21T01:23:45Z"
    def response(req):
        assert req.headers["last-event-id"] == cursor
        return httpx.Response(200, headers={"content-type": "text/event-stream"},
                              content=b'event: stale\n\n: heartbeat\n\ndata: {"ok":true}\n\n')
    async with client(response) as c:
        grant = ("GET " + path,)
        result = await console.request(c, grant, "GET", path, events=1, last_event_id=cursor)
        assert result["events"] == [{"data": {"ok": True}}]
        with pytest.raises(ArcanaError):
            await console.request(c, grant, "GET", path, events=1, last_event_id=cursor + "\r\n")


SUB = "/restconf/data/arcana-fleet:fleet/host=a9/ietf-subscribed-notifications:establish-subscription"


async def test_subscription_grant_follows_only_returned_id():
    calls = []
    def response(req):
        calls.append((req.method, req.url.host, req.url.path))
        if req.method == "POST":
            return httpx.Response(200, json={"ietf-subscribed-notifications:output": {
                "id": 42, "ietf-restconf-subscribed-notifications:uri": "https://invalid.example/other",
            }})
        return httpx.Response(200, headers={"content-type": "text/event-stream"},
                              content=b'data: {"sample":1}\n\n')
    rules = ("POST " + SUB,)
    async with client(response) as c:
        with pytest.raises(ArcanaError):
            await console.subscribe(c, (), SUB, {"stream": "NETCONF"}, 1)
        result = await console.subscribe(c, rules, SUB, {"stream": "NETCONF"}, 1)
        assert result["events"] == [{"data": {"sample": 1}}]
        with pytest.raises(ArcanaError):
            await console.request(c, rules, "GET", "/restconf/subscriptions/42", events=1)
    assert calls == [("POST", "console.invalid", SUB),
                     ("GET", "console.invalid", "/restconf/subscriptions/42")]
    tools = await create_server(Settings(BASE, "fixture", console_rules=rules)).list_tools()
    assert "console_subscribe" in {t.name for t in tools}


@pytest.mark.parametrize("number", [None, False, -1, 2**31, "../other"])
async def test_subscription_rejects_invalid_ids(number):
    def response(req):
        assert req.method == "POST"
        return httpx.Response(200, json={"ietf-subscribed-notifications:output": {"id": number}})
    async with client(response) as c:
        with pytest.raises(ArcanaError, match="Invalid subscription"):
            await console.subscribe(c, ("POST " + SUB,), SUB, {"stream": "NETCONF"}, 1)


def test_schema_traversal():
    action = {"path": "/a:list/reload", "kind": "action"}
    leaf = {"path": "/a:list/(select)/(case)/name", "kind": "leaf", "mandatory": True}
    doc = {
        "nodes": [{"path": "/a:list", "kind": "list", "keys": ["name"], "children": [
            {"path": "/a:list/(select)", "kind": "choice", "cases": [
                {"path": "/a:list/(select)/(case)", "kind": "case", "children": [leaf]},
            ]},
        ]}],
        "augments": [{"target": "/a:list", "nodes": [action]}],
    }
    result = console.schema_nodes(doc, "", None, 0, 1)
    assert result["total"] == 5 and result["next_offset"] == 1
    assert result["items"] == [{"path": "/a:list", "kind": "list", "keys": ["name"]}]
    assert console.schema_nodes(doc, "NAME", "leaf", 0, 5)["items"] == [leaf]
    assert console.schema_nodes(doc, "", "action", 0, 5)["items"] == [
        {**action, "augment_target": "/a:list"}
    ]


@pytest.mark.parametrize("doc", [None, {}, {"nodes": [1]}, {"nodes": [], "augments": [None]}])
def test_schema_rejects_malformed_nodes(doc):
    with pytest.raises(ArcanaError):
        console.schema_nodes(doc, "", None, 0, 1)


def test_management_catalog():
    rows = console.catalog("settings/telegram-test", 0, 10, ())["items"]
    node = next(row for row in rows if "node" in row)
    assert node["interactive_write"] and node["adapter_restricted"]
    assert node["write_role"] == "owner"
    assert console.catalog("runs/run=*/approve", 0, 10, ())["items"][0]["api_access"] == "write"


@pytest.mark.parametrize("suffix,module", [
    ("arcana-console:workflows/workflow=example/run", "arcana-console"),
    ("arcana-fleet:fleet/host=1/arcana-jobs:jobs/job=42/confirm", "arcana-jobs"),
    ("arcana-console:runs/run=prefix:value/stop", "arcana-console"),
])
async def test_management_action(suffix, module):
    import json
    path = "/restconf/data/" + suffix
    rule = "POST " + path
    calls = []

    def handle(req):
        calls.append((req.method, req.url.path, json.loads(req.content)))
        return httpx.Response(204)

    server = create_server(Settings(BASE, "fixture", console_rules=(rule,)),
                           client_factory=lambda: client(handle))
    for other, confirm in [(path, ""), (path + "x", rule + "x")]:
        with pytest.raises(Exception, match="exact granted"):
            await server.call_tool("console_action", {"path": other, "confirm": confirm})
    await server.call_tool("console_action", {"path": path, "confirm": rule})
    assert calls == [("POST", path, {module + ":input": {}})]


def test_action_rpc_envelope():
    assert console.action_body("/restconf/operations/ietf-vn:vn-compute", {"id": 1}) == {
        "ietf-vn:input": {"id": 1}}
    with pytest.raises(ArcanaError):
        console.action_body("/restconf/data/not-qualified", {})


async def test_configuration_inventory_is_explicit_and_excludes_all_file_text():
    path = "/restconf/data/arcana-console:hosts/host=a9/configuration"
    key = "arcana-console:configuration"
    bundle = {"arcana": "host", "format": 1, "files": [
        {"path": "/etc/example", "text": "private", "mode": "0644"},
        {"path": "/etc/other", "secret": True, "text": "private"}],
        "packages": [{"name": "example", "unknown": "private"}]}
    rules = ("GET " + path,)
    Settings(BASE, "fixture", console_rules=rules)
    for rule in ("POST " + path, "GET " + path.replace("/configuration", "/export-configuration")):
        with pytest.raises(ConfigError):
            Settings(BASE, "fixture", console_rules=(rule,))
    async with client(lambda req: httpx.Response(200, json={key: {"ok": True, "data": bundle}})) as c:
        with pytest.raises(ArcanaError):
            await console.request(c, (), "GET", path)
        result = await console.request(c, rules, "GET", path)
        assert result["data"][key] == {"format": 1, "files": [
            {"path": "/etc/example", "mode": "0644"}, {"path": "/etc/other"}],
            "packages": [{"name": "example"}]}
        bundle["format"] = 2
        with pytest.raises(ArcanaError, match="Invalid Console JSON"):
            await console.request(c, rules, "GET", path)


def test_native_job_catalog_distinguishes_workflow_names():
    row = next(row for row in console.catalog("service-action", 0, 50, ())["items"]
               if row.get("job_kind") == "service-action")
    assert "workflow_fields" in row
    fields = console.catalog("route_name", 0, 50, ())["items"]
    assert any(row.get("workflow_field") == "route_name"
               and row.get("change_field") == "route-name" for row in fields)


@pytest.mark.parametrize("method,handler", [
    ("GET", "api_sdwan"),
    ("OPTIONS", "api_restconf_data"),
])
async def test_console_routes_by_path_and_method(method, handler):
    assert console.route(RESOURCE, method)[0] == handler

    def response(req):
        assert req.method == method
        assert req.url.path == RESOURCE
        return httpx.Response(204)

    async with client(response) as c:
        result = await console.request(c, None, method, RESOURCE)
    assert result["status"] == 204


@pytest.mark.parametrize("path", [
    "/restconf/data/arcana-fleet:fleet/host=1/arcana-jobs:submit",
    "/restconf/data/arcana-fleet:fleet/host=1/arcana-jobs:dry-run",
    "/restconf/data/arcana-fleet:fleet/host=1/arcana-jobs:%73ubmit",
    "/restconf/ds/ietf-datastores:running/arcana-fleet:fleet/host=1/arcana-jobs:submit",
    "/restconf/operations/arcana-jobs:job-submit",
    "/restconf/operations/arcana-jobs:job-dry-run",
    "/restconf/operations/job-submit",
    "/restconf/data/arcana-fleet:fleet/host=1/arcana-jobs:submit=example",
])
async def test_raw_job_rpc_remains_restricted_under_all_permissions(path):
    async with client(lambda req: pytest.fail("unexpected request")) as c:
        with pytest.raises(ArcanaError):
            await console.request(c, None, "POST", path)


@pytest.mark.parametrize("operation", ["submit", "dry-run"])
async def test_native_job_rpc_opt_in_is_exact(operation):
    mount = "/restconf/data/arcana-fleet:fleet/host=1/arcana-jobs:"
    path = mount + operation
    calls = []

    def response(req):
        calls.append((req.method, req.url.path))
        return httpx.Response(204)

    async with client(response) as c:
        for method, other in [("GET", path), ("POST", RESOURCE),
                              ("POST", path.replace("host=1", "host=123456789")),
                              ("POST", path.replace("/data/", "/ds/candidate/"))]:
            with pytest.raises(ArcanaError, match="not enabled"):
                await console.request(c, None, method, other, job_rpc=True)
        with pytest.raises(ArcanaError):
            await console.request(c, None, "POST", path, job_rpc=True,
                                  body={"arcana-jobs:input": {"run-test-profile": {}}})
        await console.request(c, ("POST " + path,), "POST", path, job_rpc=True)
    assert calls == [("POST", path)]


async def test_subscription_state_preserves_boolean_without_exposing_credentials():
    path = "/restconf/data/arcana-console:hosts/host=a9/subscription"
    data = {"token": True, "candidate": {}}

    async with client(lambda req: httpx.Response(200, json=data)) as c:
        with pytest.raises(ArcanaError):
            await console.request(c, (), "GET", path)
        result = await console.request(c, None, "GET", path)
        assert result["data"] == {"token_configured": True, "candidate": {}}
        data["token"] = "private"
        with pytest.raises(ArcanaError, match="Sensitive response"):
            await console.request(c, None, "GET", path)
        data.update(token=True, candidate={"arcana-notif:token": "private"})
        with pytest.raises(ArcanaError, match="Sensitive response"):
            await console.request(c, None, "GET", path)


async def test_acknowledge_console_warning_on_explicit_change_only():
    path = ("/restconf/ds/ietf-datastores:operational/arcana-fleet:fleet/host=a9/"
            "arcana-services:services/service=example/reload")
    calls = []

    def response(req):
        calls.append((req.method, req.url.path, req.url.query))
        return httpx.Response(204)

    server = create_server(Settings(BASE, "fixture"), client_factory=lambda: client(response))
    args = {"path": path, "confirm": "POST " + path,
            "query": {"arcana-accept": "rc-conf-files,rc-conf-conflict"}}
    await server.call_tool("console_action", args)
    async with client(response) as c:
        with pytest.raises(ArcanaError, match="Invalid Console request"):
            await console.request(c, None, "GET", path, query=args["query"])
        for tags in ("", "rc-conf-files,,", "unexpected tag", "token",
                     "a,b,c,d,e,f,g,h,i", "x" * 65):
            with pytest.raises(ArcanaError, match="Invalid Console request"):
                await console.request(c, None, "POST", path, query={"arcana-accept": tags})
    assert calls == [("POST", path, b"arcana-accept=rc-conf-files,rc-conf-conflict")]


async def test_console_refusal_displays_only_bounded_error_identifiers():
    refuse = {"ietf-restconf:errors": {"error": [
        {"error-tag": "operation-failed", "error-app-tag": "rc-conf-files",
         "error-message": "private details", "error-path": "/private"},
        {"error-tag": "x" * 65, "error-app-tag": "Bearer credential"},
        {"error-app-tag": "token"},
    ]}}
    async with client(lambda req: httpx.Response(409, json=refuse)) as c:
        with pytest.raises(ArcanaError) as error:
            await console.request(c, None, "PUT", RESOURCE)
    assert error.value.status == 409
    assert "operation-failed" in str(error.value)
    assert "rc-conf-files" in str(error.value)
    for name in ("private", "Bearer", "token", "x" * 65):
        assert name not in str(error.value)


@pytest.mark.parametrize("datastore", ["data", "ds/ietf-datastores:operational"])
@pytest.mark.parametrize("action", ["read", "confirm", "cancel", "arcana-jobs:read", "confirm=example"])
async def test_raw_job_actions_require_typed_tools_or_existing_exact_grants(datastore, action):
    path = (f"/restconf/{datastore}/arcana-fleet:fleet/host=a9/"
            f"arcana-jobs:jobs/job=42/{action}")
    calls = []

    def response(req):
        calls.append((req.method, req.url.path))
        return httpx.Response(204)

    async with client(response) as c:
        with pytest.raises(ArcanaError, match="mounted job action"):
            await console.request(c, None, "POST", path)
        assert calls == []
        result = await console.request(c, ("POST " + path,), "POST", path)
    assert result["status"] == 204
    assert calls == [("POST", path)]


async def test_console_write_rejects_a_direct_test_job_definition():
    path = "/restconf/data/arcana-console:workflows"
    workflow = {"workflow": [{"step": [{"job": {
        "kind": "run-test-profile", "jail": "example", "profile": "smoke",
    }}]}]}
    async with client(lambda req: pytest.fail("unexpected request")) as c:
        with pytest.raises(ArcanaError, match="Invalid Console request"):
            await console.request(c, None, "POST", path, body={"arcana-console:workflows": workflow})
