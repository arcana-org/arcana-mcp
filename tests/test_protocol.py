"""Cross the stdio and HTTPS boundaries with a real MCP client and a local Arcana fixture."""

from __future__ import annotations

import base64
import ipaddress
import json
import ssl
import sys
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from urllib.parse import unquote, urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


@pytest.fixture
def arcana_https(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Arcana test fixture")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "fixture.pem", tmp_path / "fixture.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    token = "arcw_" + "1" * 64
    token_path = tmp_path / "fixture-token"
    token_path.write_text(token)
    jail = {
        "name": "lab.smoke",
        "state": "running",
        "configured": True,
        "jid": 71,
        "vnet": False,
    }
    host = "/restconf/data/arcana-fleet:fleet/host=ace"
    calls = []
    job = {
        "id": "41",
        "created": "1700000000",
        "title": "test profile smoke in jail lab.smoke",
        "kind": "run-test-profile",
        "state": "done",
        "jail": jail["name"],
        "ok": True,
    }
    trace = {
        **job,
        "step": [
            {
                "id": "1",
                "label": "run-test-profile",
                "exit": 0,
                "status": "ok",
                "detail": "exited",
                "output": base64.b64encode(b"smoke_test:smoke  ->  passed\n").decode(),
            }
        ],
    }

    native_path = host + "/arcana-jobs:jobs/job=42"
    native_job = {"id": "42", "kind": "if-address", "state": "unconfirmed",
                  "confirm-by": "1700000025", "jail": jail["name"]}
    image = {"name": "lab-image", "jail": "lab.build", "bytes": "4096",
             "state": "ready", "credential": "synthetic-image-secret"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, code, payload):
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/yang-data+json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def handle_request(self):
            path = unquote(urlsplit(self.path).path)
            data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            params = json.loads(data) if data else None
            calls.append((self.command, path, params))
            if self.headers.get("Authorization") != f"Bearer {token}":
                self.reply(401, {})
                return
            if self.command == "GET":
                resources = {
                    "/restconf/data/arcana-fleet:fleet": {
                        "arcana-fleet:fleet": {"host": [{"id": "ace", "name": "lab"}]}
                    },
                    host + "/arcana-jobs:jobs/job=41": {"arcana-jobs:job": [job]},
                    native_path: {"arcana-jobs:job": [native_job]},
                    host + "/arcana-jobs:jobs": {"arcana-jobs:jobs": {"job": [job]}},
                    host + "/arcana-jails:jails": {
                        "arcana-jails:jails": {"jail": [jail]}
                    },
                    host + "/arcana-jails:jails/jail=lab.smoke": {
                        "arcana-jails:jail": [jail]
                    },
                    host + "/arcana-host:host/agent": {
                        "arcana-host:agent": {
                            "version": "test",
                            "feature": ["run-test-profile"],
                            "developer-mode": True,
                        }
                    },
                }
                if path in resources:
                    self.reply(200, resources[path])
                    return
            if self.command == "POST" and path == host + "/arcana-jobs:submit":
                change = params["arcana-jobs:input"]["change"][0]
                job_id = "41" if "run-test-profile" in change else "42"
                self.reply(200, {"arcana-jobs:output": {"id": [job_id]}})
                return
            if self.command == "POST" and path == host + "/arcana-jobs:dry-run":
                self.reply(200, {"arcana-jobs:output": {"step": [
                    {"id": 1, "kind": "exec", "status": "incomplete", "label": "ifconfig",
                     "output": "c3ludGhldGljCg=="},
                ]}})
                return
            if self.command == "POST" and path == native_path + "/confirm":
                native_job["state"] = "done"
                self.send_response(204)
                self.end_headers()
                return
            if self.command == "POST" and path == host + "/arcana-builder:builder/images":
                self.reply(200, {"arcana-builder:output": {"image": [image]}})
                return
            if (
                self.command == "POST"
                and path == host + "/arcana-jobs:jobs/job=41/read"
            ):
                self.reply(200, {"arcana-jobs:output": trace})
                return
            self.reply(
                404,
                {"ietf-restconf:errors": {"error": [{"error-tag": "data-missing"}]}},
            )

        do_GET = do_POST = handle_request

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as http:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_path, key_path)
        http.socket = ctx.wrap_socket(http.socket, server_side=True)
        thread = Thread(target=http.serve_forever, daemon=True)
        thread.start()
        try:
            yield (
                {
                    "ARCANA_BASE_URL": f"https://127.0.0.1:{http.server_port}",
                    "ARCANA_CA_FILE": str(cert_path),
                    "ARCANA_TOKEN_FILE": str(token_path),
                    "ARCANA_MCP_ENABLE_TEST_RUNS": "true",
                    "ARCANA_MCP_WRITE_HOST": "ace",
                    "ARCANA_MCP_WRITE_JAIL": "lab.smoke",
                },
                calls,
            )
        finally:
            http.shutdown()
            thread.join()


@pytest.mark.asyncio
@pytest.mark.parametrize("scoped", [True, False])
async def test_mcp_client_to_arcana(arcana_https, scoped):
    env, calls = arcana_https
    if not scoped:
        env = {key: value for key, value in env.items() if not key.startswith("ARCANA_MCP_")}
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "arcana_mcp"], env=env
    )
    async with (
        stdio_client(params) as (reader, writer),
        ClientSession(reader, writer) as session,
    ):
        await session.initialize()
        tools = await session.list_tools()
        assert {"get_jail", "run_test_profile", "get_test_job"} <= {
            t.name for t in tools.tools
        }
        resources = await session.list_resources()
        assert "arcana://test-policy" in {str(r.uri) for r in resources.resources}
        hosts = await session.call_tool("list_hosts")
        assert not hosts.isError, hosts.content
        assert "ace" in hosts.content[0].text
        target = {"host_id": "ace", "jail_name": "lab.smoke"}
        result = await session.call_tool("get_jail", target)
        assert not result.isError, result.content
        assert "lab.smoke" in result.content[0].text

        wrong = await session.call_tool(
            "run_test_profile", {**target, "jail_name": "other", "profile": "smoke"}
        )
        assert wrong.isError
        assert not any(method == "POST" for method, _, _ in calls)
        assert (not scoped) == ("console_change" in {tool.name for tool in tools.tools})

        queued = await session.call_tool(
            "run_test_profile", {**target, "profile": "smoke"}
        )
        assert not queued.isError, queued.content
        assert "41" in queued.content[0].text
        assert len([r for r in calls if r[1].endswith("/arcana-jobs:submit")]) == 1
        recent = await session.call_tool("list_test_jobs", target)
        assert not recent.isError, recent.content
        assert recent.structuredContent["jobs"][0]["job_id"] == "41"
        assert (
            recent.structuredContent["jobs"][0]["title"]
            == "test profile smoke in jail lab.smoke"
        )
        finished = await session.call_tool(
            "get_test_job", {"host_id": "ace", "job_id": "41"}
        )
        assert not finished.isError, finished.content
        assert finished.structuredContent["state"] == "done"
        assert finished.structuredContent["outcome"] == "passed"
        assert "smoke_test:smoke" in str(finished.structuredContent["result"])
        posted = [
            body
            for verb, path, body in calls
            if verb == "POST" and path.endswith("/arcana-jobs:submit")
        ]
        assert posted == [
            {
                "arcana-jobs:input": {
                    "change": [
                        {
                            "run-test-profile": {
                                "jail": "lab.smoke",
                                "profile": "smoke",
                            }
                        }
                    ]
                }
            }
        ]
        assert "arcw_" not in json.dumps(
            [r.model_dump(mode="json") for r in (hosts, result, queued, finished)]
        )


@pytest.mark.asyncio
async def test_default_stdio_previews_and_confirms_safe_job(arcana_https):
    env, calls = arcana_https
    env = {key: value for key, value in env.items() if not key.startswith("ARCANA_MCP_")}
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "arcana_mcp"], env=env
    )
    async with (
        stdio_client(params) as (reader, writer),
        ClientSession(reader, writer) as session,
    ):
        await session.initialize()
        target = {"host_id": "ace", "jail_name": "lab.smoke"}
        change = {"if-address": {"interface": "lo0", "address": "192.0.2.1/32"}}
        batch = {**target, "changes": [change], "safe_timeout": 25}
        plan = await session.call_tool("preview_job", batch)
        assert not plan.isError, plan.content
        assert plan.structuredContent["steps"] == [
            {"id": 1, "kind": "exec", "status": "incomplete", "label": "ifconfig"},
        ]
        submitted = await session.call_tool("submit_job", {
            **batch, "confirm": "submit host=ace/jail=lab.smoke",
        })
        assert not submitted.isError, submitted.content
        assert submitted.structuredContent["job_ids"] == ["42"]
        ref = {**target, "job_id": "42"}
        pending = await session.call_tool("get_job", ref)
        assert not pending.isError, pending.content
        assert pending.structuredContent["state"] == "unconfirmed"
        assert pending.structuredContent["confirm-by"] == "1700000025"
        ack = await session.call_tool("confirm_job", {
            **ref, "confirm": "confirm host=ace/jail=lab.smoke/job=42",
        })
        assert not ack.isError, ack.content
        assert ack.structuredContent["acknowledged"] is True
        done = await session.call_tool("get_job", ref)
        assert not done.isError, done.content
        assert done.structuredContent["state"] == "done"

        images = await session.call_tool("list_builder_images", {"host_id": "ace"})
        assert not images.isError, images.content
        assert images.structuredContent["items"] == [
            {"name": "lab-image", "jail": "lab.build", "bytes": "4096", "state": "ready"},
        ]
        assert "synthetic-image-secret" not in json.dumps(images.model_dump(mode="json"))

    host = "/restconf/data/arcana-fleet:fleet/host=ace"
    body = {"arcana-jobs:input": {"change": [{
        "if-address": {"interface": "lo0", "address": "192.0.2.1/32", "jail": "lab.smoke"},
        "safe": True, "safe-wait": 25,
    }]}}
    writes = [(path, payload) for method, path, payload in calls if method == "POST"]
    assert writes == [
        (host + "/arcana-jobs:dry-run", body),
        (host + "/arcana-jobs:submit", body),
        (host + "/arcana-jobs:jobs/job=42/confirm", {"arcana-jobs:input": {}}),
        (host + "/arcana-builder:builder/images", {"arcana-builder:input": {}}),
    ]


@pytest.mark.asyncio
async def test_catalog_only_stdio(tmp_path):
    import gzip

    index = tmp_path / "schema.json.gz"
    index.write_bytes(gzip.compress(json.dumps({
        "example@2026-12-01": ["/example:items/item", "/example:items/item/name"]
    }).encode()))
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "arcana_mcp", "--catalog-only", str(index)],
        env={"ARCANA_TOKEN_FILE": str(tmp_path / "must-not-be-opened")},
    )
    async with (
        stdio_client(params) as (reader, writer),
        ClientSession(reader, writer) as session,
    ):
        await session.initialize()
        tools = (await session.list_tools()).tools
        assert {t.name for t in tools} == {"console_catalog", "search_schema_paths"}
        assert all(t.annotations.readOnlyHint and not t.annotations.openWorldHint for t in tools)
        res = await session.call_tool("search_schema_paths", {"search": "ITEM", "limit": 1})
        assert res.structuredContent["next_offset"] == 1
        assert res.structuredContent["total"] == 2
        assert res.structuredContent["mode"] == "offline"
        catalog = await session.call_tool("console_catalog", {"search": "arcana-console@"})
        assert catalog.structuredContent["mode"] == "offline"
        assert "grants" not in catalog.structuredContent
        assert (await session.call_tool("list_hosts")).isError
