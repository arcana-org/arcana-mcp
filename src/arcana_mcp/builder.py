"""Read Arcana's host image and managed bhyve inventories."""

from operator import itemgetter
import re
from typing import Annotated, Any

from mcp.server.fastmcp.exceptions import ToolError
from pydantic import Field

from .client import ArcanaError, _host, _invalid, _malformed, _object, _rows, _select
from .console import page


def _text(value):
    return isinstance(value, str)


def _uint(value, maximum):
    return type(value) is int and 0 <= value <= maximum


def _uint64(value):
    return (
        isinstance(value, str)
        and re.fullmatch(r"0|[1-9][0-9]{0,19}", value) is not None
        and int(value) <= 2**64 - 1
    )


IMAGE_FIELDS = {
    "name": _text,
    "jail": _text,
    "version": _text,
    "arch": _text,
    "size": lambda value: _uint(value, 255),
    "bytes": _uint64,
    "sha256": lambda value: _text(value) and re.fullmatch(r"[0-9a-fA-F]{64}", value),
    "state": _text,
}

VM_FIELDS = {
    "name": _text,
    "image": _text,
    "cpus": lambda value: _uint(value, 255),
    "memory": lambda value: _uint(value, 65535),
    "state": lambda value: value in ("stopped", "running", "unknown"),
    "booted": lambda value: type(value) is bool,
    "disk-bytes": _uint64,
}


async def _inventory(client, path, key, fields):
    try:
        reply = await client._request("POST", path, body={"arcana-builder:input": {}})
    except ArcanaError as error:
        # RESTCONF returns 204 for a successful action with no output.
        if error.status == 204:
            return []
        raise
    output = _object(reply.get("arcana-builder:output"))
    items = []
    names = set()
    for row in _rows(output.get(key, [])):
        item = _select(row, tuple(fields))
        if not item.get("name") or any(not fields[name](value) for name, value in item.items()):
            raise _malformed()
        if item["name"] in names:
            raise _malformed()
        names.add(item["name"])
        items.append(item)
    return sorted(items, key=itemgetter("name"))


def register(server, factory, require_access, read_only):
    async def read(host_id, jail_name, offset, limit, action, key, fields):
        require_access()
        try:
            if jail_name is not None:
                raise _invalid("Builder and VM inventories are host-only.")
            path = f"{_host(host_id)}/arcana-builder:builder/{action}"
            async with factory() as client:
                items = await _inventory(client, path, key, fields)
            return {"host_id": host_id, **page(items, offset, limit)}
        except ArcanaError as error:
            raise ToolError(f"{error.code}: {error.message}") from None

    @server.tool(annotations=read_only)
    async def list_builder_images(
        host_id: str,
        offset: Annotated[int, Field(ge=0, strict=True)] = 0,
        limit: Annotated[int, Field(ge=1, le=256, strict=True)] = 50,
        jail_name: Annotated[str | None, Field(description="Leave unset for this host-only action.")] = None,
    ) -> dict[str, Any]:
        """List published Poudriere disk image metadata on a host."""
        return await read(host_id, jail_name, offset, limit, "images", "image", IMAGE_FIELDS)

    @server.tool(annotations=read_only)
    async def list_bhyve_vms(
        host_id: str,
        offset: Annotated[int, Field(ge=0, strict=True)] = 0,
        limit: Annotated[int, Field(ge=1, le=256, strict=True)] = 50,
        jail_name: Annotated[str | None, Field(description="Leave unset for this host-only action.")] = None,
    ) -> dict[str, Any]:
        """List managed bhyve guests on a host with observed runtime and boot status."""
        return await read(host_id, jail_name, offset, limit, "bhyve", "vm", VM_FIELDS)
