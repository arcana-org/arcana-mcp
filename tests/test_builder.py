import json

import httpx
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations
import pytest

from arcana_mcp import builder
from arcana_mcp.client import ArcanaClient, FLEET, MEDIA_TYPE


def inventory_server(respond, require_access=lambda: None):
    server = FastMCP("Arcana")
    builder.register(
        server,
        lambda: ArcanaClient(
            "https://arcana.test", "sample", transport=httpx.MockTransport(respond),
        ),
        require_access,
        ToolAnnotations(readOnlyHint=True),
    )
    return server


@pytest.mark.asyncio
async def test_image_inventory_is_a_host_read_with_filtered_pages():
    calls = []

    def respond(request):
        calls.append("inventory")
        assert request.method == "POST"
        assert str(request.url) == f"https://arcana.test{FLEET}/host=a9/arcana-builder:builder/images"
        assert request.headers["content-type"] == MEDIA_TYPE
        assert json.loads(request.content) == {"arcana-builder:input": {}}
        return httpx.Response(200, json={"arcana-builder:output": {"image": [
            {"name": "z-last", "size": 4, "bytes": "18446744073709551615",
             "sha256": "a" * 64, "state": "ready", "jail": "sample-build",
             "version": "16.0-CURRENT", "arch": "amd64", "log": "private log"},
            {"name": "a-first"},
        ]}, "warnings": ["private warning"]})

    server = inventory_server(respond, lambda: calls.append("access"))
    _, result = await server.call_tool("list_builder_images", {"host_id": "a9", "limit": 1})
    assert result == {"host_id": "a9", "items": [{"name": "a-first"}], "total": 2, "next_offset": 1}
    _, result = await server.call_tool("list_builder_images", {
        "host_id": "a9", "offset": result["next_offset"], "limit": 1,
    })
    assert result == {"host_id": "a9", "items": [
        {"name": "z-last", "size": 4, "bytes": "18446744073709551615",
         "sha256": "a" * 64, "state": "ready", "jail": "sample-build",
         "version": "16.0-CURRENT", "arch": "amd64"},
    ], "total": 2, "next_offset": None}
    assert calls == ["access", "inventory", "access", "inventory"]


@pytest.mark.asyncio
async def test_bhyve_inventory_reports_booted_only_when_observed():
    def respond(request):
        assert request.method == "POST"
        assert request.url.path == FLEET + "/host=a9/arcana-builder:builder/bhyve"
        assert json.loads(request.content) == {"arcana-builder:input": {}}
        return httpx.Response(200, json={"arcana-builder:output": {"vm": [
            {"name": "vm1", "image": "sample-image", "state": "running", "cpus": 2,
             "memory": 512, "disk-bytes": "4294967296", "serial-log": "private log"},
            {"name": "vm2", "state": "running", "booted": False},
            {"name": "vm3", "state": "running", "booted": True},
            {"name": "vm4", "state": "unknown", "booted": False},
        ]}})

    _, result = await inventory_server(respond).call_tool("list_bhyve_vms", {"host_id": "a9"})
    assert result["items"] == [
        {"name": "vm1", "image": "sample-image", "state": "running", "cpus": 2,
         "memory": 512, "disk-bytes": "4294967296"},
        {"name": "vm2", "state": "running", "booted": False},
        {"name": "vm3", "state": "running", "booted": True},
        {"name": "vm4", "state": "unknown", "booted": False},
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("bad_field", [
    {"name": None}, {"cpus": True}, {"cpus": 256}, {"memory": 65536},
    {"disk-bytes": 8}, {"disk-bytes": "18446744073709551616"},
    {"disk-bytes": "08"}, {"state": "private bad-state"}, {"booted": "true"},
])
async def test_bhyve_inventory_rejects_malformed_projected_fields(bad_field):
    def respond(_request):
        row = {"name": "vm1", **bad_field}
        return httpx.Response(200, json={"arcana-builder:output": {"vm": [row]}})

    with pytest.raises(ToolError, match="invalid_response"):
        await inventory_server(respond).call_tool("list_bhyve_vms", {"host_id": "a9"})


@pytest.mark.asyncio
async def test_builder_inventory_empty_and_rejects_jail_scope():
    def respond(_request):
        return httpx.Response(204)

    _, result = await inventory_server(respond).call_tool("list_bhyve_vms", {"host_id": "a9"})
    assert result == {"host_id": "a9", "items": [], "total": 0, "next_offset": None}

    def unexpected(_request):
        pytest.fail("jail-scoped inventory made a request")

    with pytest.raises(ToolError, match="host-only"):
        await inventory_server(unexpected).call_tool("list_builder_images", {
            "host_id": "a9", "jail_name": "sample-jail",
        })
