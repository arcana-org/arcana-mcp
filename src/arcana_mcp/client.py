"""Typed operations on Arcana's mounted RESTCONF data and test-profile job."""

import asyncio
import base64
import binascii
import json
from ipaddress import ip_address
import re
import ssl
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

FLEET = "/restconf/data/arcana-fleet:fleet"
MEDIA_TYPE = "application/yang-data+json"
MAX_RESPONSE = 4 * 1024 * 1024
MAX_TEST_OUTPUT = 16 * 1024
TEST_FEATURE = "run-test-profile"
JAIL_FIELDS = (
    "name",
    "state",
    "jid",
    "configured",
    "hostname",
    "ip4",
    "ip6",
    "vnet",
    "osrelease",
    "parent",
    "children",
    "nproc",
    "lne",
)
JOB_FIELDS = ("id", "kind", "state", "jail", "ok", "created", "started", "finished")
PROGRESS_FIELDS = ("confirm-by", "steps-done", "steps-total")
SAMPLE_FIELDS = ("time", "delay", "ipdv", "loss", "min", "max", "sent", "received")
JOB_STATES = ("queued", "running", "done", "cancelled", "unconfirmed")


class ArcanaError(Exception):
    """An upstream or validation error safe to return to an MCP client."""

    def __init__(self, code: str, message: str, status: int | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def _invalid(message: str) -> ArcanaError:
    return ArcanaError("invalid_argument", message)


def _malformed() -> ArcanaError:
    return ArcanaError(
        "invalid_response", "Arcana returned an unexpected RESTCONF response."
    )


def _object(value: Any) -> dict:
    if not isinstance(value, dict):
        raise _malformed()
    return value


def _rows(value: Any) -> list[dict]:
    if not isinstance(value, list) or any(not isinstance(row, dict) for row in value):
        raise _malformed()
    return value


def _strings(value: Any) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise _malformed()
    return value


def _select(row: dict, fields: tuple[str, ...]) -> dict:
    return {field: row[field] for field in fields if field in row}


def _host(host_id: str) -> str:
    if not isinstance(host_id, str) or not re.fullmatch(r"[0-9a-f]{1,8}", host_id):
        raise _invalid("Use a host ID returned by list_hosts.")
    return f"{FLEET}/host={host_id}"


def _jail(name: str) -> str:
    # Arcana valid_jail(): jail(8) treats an all-digit identifier as a live JID.
    if (
        not isinstance(name, str)
        or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}", name)
        or ".." in name
        or name.isdigit()
    ):
        raise _invalid("Use a named jail from list_jails.")
    return name


def _lne(host_id: str, jail: dict) -> str:
    if (
        jail.get("state") != "running"
        or jail.get("vnet") is not True
        or jail.get("lne") != jail["name"]
    ):
        raise ArcanaError(
            "unavailable", "A running VNET jail with its own network mount is required."
        )
    return (
        f"{_host(host_id)}/ietf-logical-network-element:logical-network-elements/"
        f"logical-network-element={_jail(jail['name'])}/root"
    )


def _job_id(value: Any) -> bool:
    return (
        isinstance(value, str)
        and re.fullmatch(r"[1-9][0-9]{0,19}", value) is not None
        and int(value) <= 2**64 - 1
    )


HOST_FACTS = (
    "hostname", "sysname", "release", "machine", "osreldate", "kernel-version",
    "ncpu", "physmem", "boot-time", "time", "securelevel",
)
STATS = (
    "cpu", "load1", "load5", "load15", "memory-total", "memory-used",
    "memory-inactive", "memory-free", "swap-total", "swap-used",
)
INVENTORY = {
    "service": ("services", ("name", "enabled", "running", "pid", "path", "rcvar")),
    "package": ("packages", ("name", "installed", "available", "automatic", "size", "origin")),
    "pool": ("storage", ("name", "size", "alloc", "free", "frag", "cap", "health", "state", "scan-percent")),
    "disk": ("storage", ("name", "size", "sectorsize", "descr", "scheme")),
    "dataset": ("storage", ("name", "type", "used", "avail", "refer", "quota", "mounted", "mountpoint", "readonly")),
    "snapshot": ("storage", ("name", "used", "refer", "creation")),
    "mount": ("storage", ("from", "on", "type", "size", "used", "avail")),
}


def _scalars(row, fields):
    selected = _select(row, fields)
    if any(not isinstance(v, (str, int, float, bool)) for v in selected.values()):
        raise _malformed()
    return selected


class ArcanaClient:
    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        verify: bool | str = True,
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        try:
            url = urlsplit(base_url)
            valid = (
                url.scheme == "https"
                and url.hostname
                and url.username is None
                and url.password is None
                and url.port != 0
                and not url.query
                and not url.fragment
                and not any(c.isspace() for c in base_url)
                and "\\" not in base_url
                and re.fullmatch(r"(?:/[A-Za-z0-9_.~-]+)*/?", url.path)
                and not any(part in {".", ".."} for part in url.path.split("/"))
            )
        except ValueError:
            valid = False
        if not valid or verify is False:
            raise ValueError(
                "Provide an HTTPS Arcana origin with certificate verification enabled."
            )
        if (
            not token
            or not token.isascii()
            or not all(32 < ord(c) < 127 for c in token)
        ):
            raise ValueError("Provide a valid Arcana bearer token.")
        self._base = base_url.rstrip("/")
        tls = (
            ssl.create_default_context(cafile=verify)
            if isinstance(verify, str)
            else verify
        )
        self._http = httpx.AsyncClient(
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": MEDIA_TYPE,
                "Accept-Encoding": "identity",
            },
            verify=tls,
            transport=transport,
            follow_redirects=False,
            trust_env=False,
            limits=httpx.Limits(max_connections=12, max_keepalive_connections=6),
            timeout=httpx.Timeout(15.0, connect=5.0, pool=5.0),
        )

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        await self.aclose()

    async def aclose(self):
        await self._http.aclose()

    async def _request(
        self,
        method: str,
        path: str,
        *,
        fields: str | None = None,
        body: dict | None = None,
        submit: bool = False,
    ) -> dict:
        options = {"params": {"fields": fields}} if fields else {}
        if body is not None:
            options.update(json=body, headers={"Content-Type": MEDIA_TYPE})
        try:
            async with asyncio.timeout(30):
                async with self._http.stream(
                    method, self._base + path, **options
                ) as response:
                    status = response.status_code
                    if status != 200:
                        if status == 401:
                            raise ArcanaError(
                                "unauthorized",
                                "Arcana rejected the configured credential.",
                                status,
                            )
                        if status == 403:
                            raise ArcanaError(
                                "forbidden", "Arcana denied this operation.", status
                            )
                        if status == 404:
                            raise ArcanaError(
                                "not_found",
                                "The requested Arcana resource was not found.",
                                status,
                            )
                        if submit and status >= 500:
                            raise ArcanaError(
                                "submission_unknown",
                                "Arcana could not confirm whether it queued this test.",
                                status,
                            )
                        raise ArcanaError(
                            "arcana_http_error",
                            f"Arcana returned HTTP {status}.",
                            status,
                        )
                    if (
                        response.headers.get("content-encoding", "identity").lower()
                        != "identity"
                    ):
                        raise ArcanaError(
                            "invalid_response",
                            "Arcana returned unsupported response encoding.",
                        )
                    data = bytearray()
                    async for chunk in response.aiter_bytes():
                        if len(data) + len(chunk) > MAX_RESPONSE:
                            raise ArcanaError(
                                "response_limit",
                                "The Arcana response exceeds the configured size limit.",
                            )
                        data.extend(chunk)
        except (TimeoutError, httpx.RequestError):
            if submit:
                raise ArcanaError(
                    "submission_unknown",
                    "The connection ended before Arcana confirmed this test submission. Do not resubmit automatically.",
                ) from None
            raise ArcanaError(
                "unreachable",
                "The Arcana console could not be reached or the request timed out.",
            ) from None
        try:
            return _object(json.loads(data))
        except (ValueError, UnicodeError, RecursionError):
            raise _malformed() from None

    async def list_hosts(self) -> dict:
        body = await self._request("GET", FLEET)
        fleet = _object(body.get("arcana-fleet:fleet"))
        hosts = []
        for row in _rows(fleet.get("host", [])):
            if not isinstance(row.get("id"), str):
                raise _malformed()
            hosts.append(_select(row, ("id", "name")))
        return {"hosts": hosts}

    async def get_host_stats(self, host_id: str) -> dict:
        body = await self._request(
            "GET", _host(host_id) + "/arcana-host:host",
            fields=";".join(HOST_FACTS) + ";stats(" + ";".join(STATS) + ")",
        )
        host = _object(body.get("arcana-host:host"))
        return {
            "host_id": host_id, "host": _scalars(host, HOST_FACTS),
            "stats": _scalars(_object(host.get("stats", {})), STATS),
        }

    async def inventory(self, host_id: str, kind: str, jail_name: str | None = None,
                        search: str = "", offset: int = 0, limit: int = 50) -> dict:
        if kind not in INVENTORY or not 1 <= limit <= 256 or offset < 0 or len(search) > 256:
            raise _invalid("Invalid inventory selection or page.")
        module, fields = INVENTORY[kind]
        base = _host(host_id)
        resource = f"arcana-{module}:{module}"
        if jail_name is None:
            body = await self._request(
                "GET", f"{base}/{resource}", fields=f"{kind}({';'.join(fields)})"
            )
            data = _object(body.get(resource))
        else:
            if module == "storage":
                raise _invalid("Storage is a host resource.")
            jail = _jail(jail_name)
            # An unnamed read lists jail entries without asking for rc.conf variables.
            path = f"{base}/arcana-jails:jails/jail={jail}/{resource}/read"
            body = await self._request("POST", path)
            data = _object(body.get(f"arcana-{module}:output"))
        key = "on" if kind == "mount" else "name"
        matches = []
        for row in _rows(data.get(kind, [])):
            if not isinstance(row.get(key), str):
                raise _malformed()
            if search.casefold() in row[key].casefold():
                matches.append(_scalars(row, fields))
        matches.sort(key=lambda row: row[key])
        end = offset + limit
        return {
            "host_id": host_id, "jail_name": jail_name, "kind": kind,
            "items": matches[offset:end], "total": len(matches),
            "next_offset": end if end < len(matches) else None,
        }

    async def list_jails(self, host_id: str) -> dict:
        body = await self._request(
            "GET",
            _host(host_id) + "/arcana-jails:jails",
            fields=f"jail({';'.join(JAIL_FIELDS)})",
        )
        jails = _object(body.get("arcana-jails:jails"))
        rows = _rows(jails.get("jail", []))
        if any(not isinstance(row.get("name"), str) for row in rows):
            raise _malformed()
        return {
            "host_id": host_id,
            "jails": [_select(row, JAIL_FIELDS) for row in rows],
        }

    async def get_jail(self, host_id: str, jail_name: str) -> dict:
        path = f"{_host(host_id)}/arcana-jails:jails/jail={_jail(jail_name)}"
        body = await self._request("GET", path, fields=";".join(JAIL_FIELDS))
        rows = _rows(body.get("arcana-jails:jail"))
        if len(rows) != 1 or rows[0].get("name") != jail_name:
            raise _malformed()
        return {"host_id": host_id, "jail": _select(rows[0], JAIL_FIELDS)}

    async def get_host_capabilities(self, host_id: str) -> dict:
        body = await self._request(
            "GET",
            _host(host_id) + "/arcana-host:host/agent",
        )
        agent = _object(body.get("arcana-host:agent"))
        return {
            "host_id": host_id,
            **_select(agent, ("version", "build")),
            "features": _strings(agent.get("feature", [])),
            "developer_mode": agent.get("developer-mode") is True,
        }

    async def get_host_network(self, host_id: str) -> dict:
        return {"host_id": host_id, "interfaces": await self._interfaces(_host(host_id))}

    async def get_jail_network(self, host_id: str, jail_name: str) -> dict:
        jail = (await self.get_jail(host_id, jail_name))["jail"]
        vnet = jail.get("vnet")
        result = {
            "host_id": host_id,
            "jail_name": jail_name,
            "state": jail.get("state"),
            "vnet": vnet,
            "ip4": _strings(jail.get("ip4", [])),
            "ip6": _strings(jail.get("ip6", [])),
            "interfaces": [],
        }
        if jail.get("state") != "running" or vnet is False:
            return result
        result["interfaces"] = await self._interfaces(_lne(host_id, jail))
        return result

    async def _interfaces(self, root: str) -> list[dict]:
        path = root + "/ietf-interfaces:interfaces"
        interfaces = []
        fields = (
            "interface(name;type;enabled;oper-status;if-index;"
            "ietf-network-instance:bind-ni-name;arcana-interfaces:tunnel-fib;"
            "arcana-interfaces:tunnel(local;remote);"
            "ietf-ip:ipv4/address(ip;prefix-length;netmask);"
            "ietf-ip:ipv6/address(ip;prefix-length))"
        )
        body = await self._request("GET", path, fields=fields)
        table = _object(body.get("ietf-interfaces:interfaces"))
        for row in _rows(table.get("interface", [])):
            iface = _select(row, ("name", "type", "enabled", "oper-status", "if-index"))
            if not isinstance(iface.get("name"), str):
                raise _malformed()
            binding = row.get("ietf-network-instance:bind-ni-name")
            if binding is not None:
                if not isinstance(binding, str) or not binding:
                    raise _malformed()
                iface["network_instance"] = binding
            if "arcana-interfaces:tunnel-fib" in row:
                fib = row["arcana-interfaces:tunnel-fib"]
                if type(fib) is not int or not 0 <= fib <= 65534:
                    raise _malformed()
                iface["tunnel_fib"] = fib
            if "arcana-interfaces:tunnel" in row:
                tunnel = _object(row["arcana-interfaces:tunnel"])
                iface["tunnel"] = _select(tunnel, ("local", "remote"))
            for family in ("ipv4", "ipv6"):
                ip = _object(row.get(f"ietf-ip:{family}", {}))
                iface[family] = [
                    _select(addr, ("ip", "prefix-length", "netmask"))
                    for addr in _rows(ip.get("address", []))
                ]
            interfaces.append(iface)
        return interfaces

    async def _fib_name(self, instances: str, fib: int) -> str:
        body = await self._request(
            "GET", instances, fields="network-instance(name;arcana-network-instance:fib)"
        )
        table = _object(body.get("ietf-network-instance:network-instances"))
        names = {}
        for instance in _rows(table.get("network-instance", [])):
            number = instance.get("arcana-network-instance:fib")
            name = instance.get("name")
            if (
                type(number) is not int
                or not 1 <= number <= 65534
                or number in names
                or not isinstance(name, str)
                or not name
                or not name.isprintable()
            ):
                raise _malformed()
            names[number] = name
        if len(set(names.values())) != len(names):
            raise _malformed()
        if fib not in names:
            raise ArcanaError("unavailable", "FIB unavailable in the selected network.")
        return names[fib]

    async def get_jail_routes(
        self,
        host_id: str,
        jail_name: str,
        family: str = "ipv6",
        limit: int = 100,
    ) -> dict:
        return await self.get_routes(host_id, _jail(jail_name), family, limit, 0)

    async def get_routes(
        self,
        host_id: str,
        jail_name: str | None = None,
        family: str = "ipv6",
        limit: int = 100,
        fib: int = 0,
        destination: str | None = None,
        offset: int | None = None,
    ) -> dict:
        if destination is not None:
            try:
                address = ip_address(destination)
            except ValueError:
                raise _invalid("Use a numeric destination address.") from None
            if not isinstance(destination, str) or offset is not None:
                raise _invalid("Use either a destination or a page offset.")
            family = f"ipv{address.version}"
        if offset is not None and (type(offset) is not int or not 0 <= offset <= 4294967295):
            raise _invalid("Use an unsigned 32-bit offset.")
        if (
            family not in ("ipv4", "ipv6")
            or type(limit) is not int
            or not 1 <= limit <= 256
        ):
            raise _invalid("Use ipv4 or ipv6 and a route limit between 1 and 256.")
        if type(fib) is not int or not 0 <= fib <= 65534:
            raise _invalid("Use a FIB number between 0 and 65534.")
        root = _host(host_id)
        scope: dict[str, Any] = {"host_id": host_id}
        if jail_name is not None:
            jail = (await self.get_jail(host_id, jail_name))["jail"]
            root = _lne(host_id, jail)
            scope["jail_name"] = jail_name
        if offset is not None:
            params = {"family": "inet6" if family == "ipv6" else "inet",
                      "fib": fib, "offset": offset}
            if jail_name is not None:
                params["jail"] = jail_name
            reply = await self._request(
                "POST", _host(host_id) + "/arcana-network:network/routes",
                body={"arcana-network:input": params},
            )
            output = _object(reply.get("arcana-network:output"))
            entries = []
            for table in _rows(output.get("rt-family", [])):
                if table.get("address-family") != ("Internet6" if family == "ipv6" else "Internet"):
                    raise _malformed()
                entries.extend(_rows(table.get("rt-entry", [])))
            fields = ("destination", "gateway", "flags", "interface-name", "metric",
                      "weight", "fib", "mtu", "path", "paths", "prefixlen", "nhop")
            page = [_select(row, fields) for row in entries[:limit]]
            more = len(entries) > limit or output.get("truncated") is True
            return {
                **scope, "family": family, "fib": fib, "offset": offset,
                "paths": page, "total": output.get("total"), "truncated": more,
                "next_offset": offset + len(page) if more and page else None,
            }
        if fib:
            instances = root + "/ietf-network-instance:network-instances"
            name = await self._fib_name(instances, fib)
            scope.update(fib=fib, network_instance=name)
            root = f"{instances}/network-instance={quote(name, safe='')}/vrf-root"
        rib = root + f"/ietf-routing:routing/ribs/rib={family}-master"
        module = f"ietf-{family}-unicast-routing"
        if destination is not None:
            scope["lookup"] = destination
            reply = await self._request(
                "POST", rib + "/active-route",
                body={"ietf-routing:input": {module + ":destination-address": destination}},
            )
            output = _object(reply.get("ietf-routing:output"))
            routes = [_object(output["route"])] if "route" in output else []
        else:
            fields = f"route({module}:destination-prefix;source-protocol;next-hop)"
            reply = await self._request("GET", rib + "/routes", fields=fields)
            routes = _rows(_object(reply.get("ietf-routing:routes")).get("route", []))
        selected = []
        for route in routes[:limit]:
            prefix = route.get(module + ":destination-prefix")
            if not isinstance(prefix, str):
                raise _malformed()
            row = {"destination": prefix, **_select(route, ("source-protocol",))}
            hop = _object(route.get("next-hop", {}))
            gateways = _rows(_object(hop.get("next-hop-list", {})).get("next-hop", []))
            if gateways:
                row["next_hops"] = [
                    _select(item, ("outgoing-interface", module + ":address"))
                    for item in gateways
                ]
            else:
                hop_fields = (
                    "outgoing-interface",
                    module + ":next-hop-address",
                    "special-next-hop",
                )
                row["next_hops"] = [_select(hop, hop_fields)] if hop else []
            selected.append(row)
        return {
            **scope,
            "family": family,
            "rib": family + "-master",
            "routes": selected,
            "total": len(routes),
            "truncated": len(routes) > limit,
        }

    async def run_test_profile(
        self, host_id: str, jail_name: str, profile: str, *,
        operation: str = "debug", selection: str | None = None,
        parallelism: int | None = None,
    ) -> dict:
        host = _host(host_id)
        _jail(jail_name)
        if not isinstance(profile, str) or not re.fullmatch(
            r"[a-z0-9][a-z0-9_-]{0,39}", profile
        ):
            raise _invalid("Use a configured test profile ID.")
        if operation not in ("debug", "list", "config", "prepare", "test", "report", "report-junit"):
            raise _invalid("Unknown Kyua operation.")
        change = {"jail": jail_name, "profile": profile}
        if selection is not None:
            component = r"[A-Za-z0-9_][A-Za-z0-9_.-]*"
            if (
                not isinstance(selection, str)
                or len(selection) > 255
                or not re.fullmatch(rf"{component}(?:/{component})*(?::{component})?", selection)
                or operation in ("config", "prepare")
                or (operation == "debug" and ":" not in selection)
            ):
                raise _invalid("Use a literal Kyua selection valid for this operation.")
            change["selection"] = selection
        if parallelism is not None:
            if type(parallelism) is not int or not 1 <= parallelism <= 32:
                raise _invalid("Use parallelism between 1 and 32.")
            change["args"] = [f"parallelism={parallelism}"]
        capabilities = await self.get_host_capabilities(host_id)
        if operation != "debug" or parallelism is not None:
            if "kyua-suite" not in capabilities["features"]:
                raise ArcanaError("unsupported", "This agent lacks kyua-suite.")
            change["verb"] = operation
        if selection is not None and "kyua-selection" not in capabilities["features"]:
            raise ArcanaError("unsupported", "This agent lacks kyua-selection.")
        if TEST_FEATURE not in capabilities["features"]:
            raise ArcanaError(
                "unsupported",
                "The selected Arcana agent does not advertise run-test-profile.",
            )
        if not capabilities["developer_mode"]:
            raise ArcanaError(
                "developer_mode_disabled",
                "The selected host has not enabled Developer Mode for jail test profiles.",
            )
        jail = (await self.get_jail(host_id, jail_name))["jail"]
        if jail.get("state") != "running":
            raise ArcanaError("jail_not_running", "The selected jail is not running.")
        body = {"arcana-jobs:input": {"change": [{"run-test-profile": change}]}}
        try:
            reply = await self._request(
                "POST", host + "/arcana-jobs:submit", body=body, submit=True
            )
            ids = _object(reply.get("arcana-jobs:output")).get("id")
        except ArcanaError as exc:
            if exc.code in {"invalid_response", "response_limit"}:
                raise ArcanaError(
                    "submission_unknown",
                    "Arcana did not confirm this test with a valid job response.",
                ) from None
            raise
        if not isinstance(ids, list) or len(ids) != 1 or not _job_id(ids[0]):
            raise ArcanaError(
                "submission_unknown",
                "Arcana accepted the request but did not return one valid job ID.",
            )
        return {
            "host_id": host_id,
            "jail_name": jail_name,
            "profile": profile,
            "job_id": ids[0],
            **({"operation": operation} if "verb" in change else {}),
            **({"selection": selection} if selection else {}),
        }

    async def list_monitors(
        self, host_id: str, jail_name: str | None = None,
        limit: int = 25, samples: int = 5,
    ) -> dict:
        if jail_name is not None:
            _jail(jail_name)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise _invalid("Use a monitor limit between 1 and 100.")
        if type(samples) is not int or not 0 <= samples <= 20:
            raise _invalid("Use a sample count between 0 and 20.")
        reply = await self._request(
            "POST", _host(host_id) + "/arcana-probe:probes/read",
            body={"arcana-probe:input": {"monitors": True}},
        )
        output = _object(reply.get("arcana-probe:output"))
        # A host and a jail can have monitors with the same ID.
        targets = [
            row for row in _rows(output.get("target", []))
            if row.get("jail") == jail_name
        ]
        monitors = []
        for row in targets[:limit]:
            if not isinstance(row.get("id"), str) or not row["id"]:
                raise _malformed()
            monitor = _select(row, (
                "id", "class", "address", "family", "fib", "state", "since",
                "sent", "received", "misses", "last-rtt",
            ))
            monitor["scope"] = "unknown"
            if "local-only" in row:
                if type(row["local-only"]) is not bool:
                    raise _malformed()
                monitor["scope"] = "local" if row["local-only"] else "remote"
            history = _rows(row.get("sample", []))
            # Arcana returns the oldest sample first.
            recent = history[-samples:] if samples else []
            monitor["samples"] = [_select(item, SAMPLE_FIELDS) for item in recent]
            monitor["samples_truncated"] = len(history) > samples
            monitors.append(monitor)
        return {
            "host_id": host_id,
            "jail_name": jail_name,
            **_select(output, ("probing", "time")),
            "monitors": monitors,
            "total": len(targets),
            "truncated": len(targets) > limit,
        }

    async def list_jobs(
        self, host_id: str, jail_name: str | None = None, limit: int = 25,
        state: str | None = None, job_id: str | None = None,
    ) -> dict:
        if state is not None and state not in JOB_STATES:
            raise _invalid("Use a valid Arcana job state.")
        if job_id is not None and not _job_id(job_id):
            raise _invalid("Use a decimal Arcana job ID.")
        return await self._jobs(host_id, jail_name, limit, state=state, job_id=job_id)

    async def list_test_jobs(
        self, host_id: str, jail_name: str, limit: int = 25
    ) -> dict:
        return await self._jobs(host_id, _jail(jail_name), limit, tests=True)

    async def _jobs(
        self, host_id: str, jail_name: str | None, limit: int, *,
        tests: bool = False, state: str | None = None, job_id: str | None = None,
    ) -> dict:
        host = _host(host_id)
        if jail_name is not None:
            _jail(jail_name)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise _invalid("Use a job limit between 1 and 100.")
        fields = JOB_FIELDS + (("title",) if tests else PROGRESS_FIELDS)
        result_fields = tuple(key for key in fields if key not in ("id", "jail", "title"))
        reply = await self._request(
            "GET", host + "/arcana-jobs:jobs", fields=f"job({';'.join(fields)})"
        )
        queue = _object(reply.get("arcana-jobs:jobs"))
        matches = []
        for row in _rows(queue.get("job", [])):
            if row.get("jail") != jail_name:
                continue
            if (row.get("kind") == TEST_FEATURE) != tests:
                continue
            if state is not None and row.get("state") != state:
                continue
            if job_id is not None and row.get("id") != job_id:
                continue
            if not _job_id(row.get("id")) or row.get("state") not in JOB_STATES:
                raise _malformed()
            if not isinstance(row.get("kind"), str) or not row["kind"]:
                raise _malformed()
            if tests and row["state"] == "unconfirmed":
                raise _malformed()
            # RFC 7951 encodes int64 Epoch seconds as decimal strings.
            for field in ("created", "started", "finished", "confirm-by"):
                if field in row and (
                    type(row[field]) not in (str, int)
                    or not re.fullmatch(r"-?[0-9]{1,19}", str(row[field]))
                    or not -(2**63) <= int(row[field]) < 2**63
                ):
                    raise _malformed()
            created = row.get("created")
            job = {"job_id": row["id"], **_select(row, result_fields)}
            if tests and isinstance(row.get("title"), str):
                job["title"] = row["title"][:512]
            matches.append(
                ((created is not None, int(created or 0), int(row["id"])), job)
            )
        matches.sort(key=lambda item: item[0], reverse=True)
        return {
            "host_id": host_id,
            "jail_name": jail_name,
            "jobs": [job for _, job in matches[:limit]],
            "total": len(matches),
            "truncated": len(matches) > limit,
        }

    async def get_test_job(
        self, host_id: str, job_id: str, *, expected_jail: str | None = None
    ) -> dict:
        host = _host(host_id)
        if not _job_id(job_id):
            raise _invalid("Use a decimal job ID returned by run_test_profile.")
        if expected_jail is not None:
            _jail(expected_jail)
        path = f"{host}/arcana-jobs:jobs/job={job_id}"
        body = await self._request("GET", path, fields=";".join(JOB_FIELDS))
        rows = _rows(body.get("arcana-jobs:job"))
        if len(rows) != 1 or rows[0].get("id") != job_id:
            raise _malformed()
        job = rows[0]
        jail = job.get("jail")
        if (
            job.get("kind") != TEST_FEATURE
            or not isinstance(jail, str)
            or not jail
            or expected_jail is not None
            and jail != expected_jail
        ):
            raise ArcanaError("not_found", "No test job matches this scope.")
        state = job.get("state")
        if state not in ("queued", "running", "done", "cancelled"):
            raise _malformed()
        result = {
            "host_id": host_id,
            "jail_name": jail,
            "job_id": job_id,
            **_select(job, ("kind", "state", "ok", "created", "started", "finished")),
        }
        if state != "done":
            return result
        result["outcome"] = "unknown"
        result["trace_available"] = False
        try:
            trace = await self._request("POST", path + "/read")
        except ArcanaError as exc:
            if exc.status == 403:
                return result
            raise
        details = _object(trace.get("arcana-jobs:output"))
        # Job IDs are local to an agent. Recheck identity in the trace reply as well.
        if (
            details.get("jail") != jail
            or details.get("kind") != TEST_FEATURE
            or details.get("state") != state
        ):
            raise ArcanaError(
                "not_found", "The test job changed before its result could be read."
            )
        result["trace_available"] = True
        if isinstance(details.get("error"), str):
            result["summary"] = details["error"][:1024]
        for step in _rows(details.get("step", [])):
            if step.get("label") == TEST_FEATURE:
                result["result"] = _test_result(step)
                result["outcome"] = result["result"]["outcome"]
                break
        return result


def _test_result(step: dict) -> dict:
    result = _select(step, ("exit", "status"))
    detail = step.get("detail", "")
    if not isinstance(detail, str):
        raise _malformed()
    outcome, _, flags = detail.partition("; ")
    if outcome in {"exited", "timed-out", "runner-error"}:
        result["runner_status"] = outcome
    result["truncated"] = flags == "output-truncated"
    encoded = step.get("output", "")
    if not isinstance(encoded, str):
        raise _malformed()
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        raise _malformed() from None
    if len(raw) > MAX_TEST_OUTPUT:
        result["truncated"] = True
    result["output"] = raw[:MAX_TEST_OUTPUT].decode("utf-8", errors="replace")
    result["outcome"] = _case_outcome(result)
    return result


def _case_outcome(result: dict) -> str:
    # Only a single-case debug verdict is recognized. Its final line is
    # emitted by Kyua after the case's own stdout/stderr. An exit code alone
    # cannot distinguish a pass, a skip, and an expected failure.
    status = result.get("runner_status")
    if status == "timed-out":
        return "timed_out"
    if status == "runner-error":
        return "runner_error"
    if status != "exited" or result["truncated"]:
        return "unknown"
    if re.search(r"(?m)^Kyua report(?:-junit)?$", result["output"]):
        return "unknown"
    lines = result["output"].rstrip("\r\n").splitlines()
    if not lines:
        return "unknown"
    case = re.fullmatch(
        r"[A-Za-z0-9_./+-]+:[A-Za-z0-9_.+-]+  ->  "
        r"(passed|skipped|expected_failure|failed|broken)(?:: .*)?",
        lines[-1],
    )
    if not case:
        return "unknown"
    verdict = case[1]
    if verdict in {"passed", "skipped", "expected_failure"} and result.get("exit") == 0:
        return verdict
    if verdict in {"failed", "broken"} and result.get("exit") == 1:
        return "failed" if verdict == "failed" else "runner_error"
    return "unknown"
