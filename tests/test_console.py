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
    assert console.catalog("", 0, 5, ())["total"] == 84 + len(console.OPERATIONS)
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


async def test_default_read_only():
    server = create_server(Settings(BASE, "fixture"))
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
