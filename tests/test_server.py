import json
import time
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.fastmcp.exceptions import ToolError

from arcana_mcp.client import ArcanaClient
from arcana_mcp.config import ConfigError, Settings
from arcana_mcp.server import READ_SCOPE, RUN_SCOPE, AccessTokenVerifier, create_server

BASE = Settings(base_url="https://console.example", token="test-backend-token")
HTTP = replace(
    BASE,
    transport="streamable-http",
    issuer="https://issuer.example",
    jwks_url="https://issuer.example/keys",
    resource_url="https://mcp.example/mcp",
    enable_test_runs=True,
    write_host="ab1",
    write_jail="qa",
)


class ConfigTests(unittest.TestCase):
    def test_remote_requires_auth_even_on_loopback(self):
        with self.assertRaises(ConfigError):
            replace(BASE, transport="streamable-http")

    def test_secret_file_and_exclusivity(self):
        with TemporaryDirectory() as temp:
            token = Path(temp) / "token"
            token.write_text("backend-secret\n", encoding="utf-8")
            env = {"ARCANA_BASE_URL": BASE.base_url, "ARCANA_TOKEN_FILE": str(token)}
            settings = Settings.from_env("stdio", env)
            self.assertEqual(settings.token, "backend-secret")
            self.assertNotIn(settings.token, repr(settings))
            with self.assertRaises(ConfigError):
                Settings.from_env("stdio", dict(env, ARCANA_TOKEN="other"))

    def test_restricted_test_submissions_require_a_complete_target(self):
        with self.assertRaises(ConfigError):
            replace(BASE, permissions="restricted", enable_test_runs=True)
        with self.assertRaises(ConfigError):
            replace(BASE, write_host="ab1")


class ServerTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def token(self, scope=READ_SCOPE, typ="at+jwt", **change):
        now = int(time.time())
        claims = {
            "iss": HTTP.issuer,
            "aud": HTTP.resource_url,
            "client_id": "test-client",
            "sub": "test-operator",
            "iat": now,
            "exp": now + 300,
            "scope": scope,
        }
        claims.update(change)
        return jwt.encode(
            claims, self.signer, algorithm="RS256", headers={"typ": typ, "kid": "test"}
        )

    async def test_verifier_requires_a_signed_access_token_for_this_resource(self):
        verifier = AccessTokenVerifier(HTTP)
        with patch.object(
            verifier.keys,
            "get_signing_key_from_jwt",
            return_value=SimpleNamespace(key=self.signer.public_key()),
        ):
            auth = await verifier.verify_token(self.token())
            self.assertEqual(auth.client_id, "test-client")
            self.assertEqual(auth.scopes, [READ_SCOPE])
            for token in [
                self.token(typ="JWT"),
                self.token(aud="https://other.example/mcp"),
                self.token(iss="https://other.example"),
                self.token(exp=10),
                "not-a-token",
            ]:
                self.assertIsNone(await verifier.verify_token(token))

    async def test_stdio_restricts_a_submitted_target_and_poll(self):
        client = AsyncMock()
        client.__aenter__.return_value = client
        client.run_test_profile.return_value = {"job_id": "23"}
        client.get_test_job.return_value = {"job_id": "23", "state": "running"}
        server = create_server(
            replace(HTTP, transport="stdio"), client_factory=lambda: client
        )
        bad = {"host_id": "ab1", "jail_name": "unrelated", "profile": "smoke"}
        with self.assertRaises(ToolError):
            await server.call_tool("run_test_profile", bad)
        client.run_test_profile.assert_not_awaited()
        await server.call_tool("run_test_profile", dict(bad, jail_name="qa"))
        client.run_test_profile.assert_awaited_once_with("ab1", "qa", "smoke")
        await server.call_tool("get_test_job", {"host_id": "ab1", "job_id": "23"})
        client.get_test_job.assert_awaited_once_with("ab1", "23", expected_jail="qa")

    async def test_list_test_jobs_uses_the_requested_and_allowed_jail(self):
        backend = AsyncMock()
        backend.__aenter__.return_value = backend
        backend.list_test_jobs.return_value = {"jobs": []}
        args = {"host_id": "abcd", "jail_name": "qa"}
        server = create_server(
            replace(BASE, write_host="abcd", write_jail="qa"),
            client_factory=lambda: backend,
        )
        for extra in [
            {"host_id": "dcba"},
            {"jail_name": "other"},
            {"limit": 0},
            {"limit": 101},
        ]:
            with self.assertRaises(ToolError):
                await server.call_tool("list_test_jobs", dict(args, **extra))
        backend.list_test_jobs.assert_not_awaited()
        await server.call_tool("list_test_jobs", args)
        backend.list_test_jobs.assert_awaited_once_with("abcd", "qa", limit=25)

    async def test_routes_scope_and_fib(self):
        backend = AsyncMock()
        backend.__aenter__.return_value = backend
        backend.get_routes.return_value = {"routes": []}
        server = create_server(BASE, client_factory=lambda: backend)
        args = {"host_id": "abcd", "jail_name": "edge", "fib": 2}
        await server.call_tool("get_routes", args)
        backend.get_routes.assert_awaited_once_with(
            "abcd", jail_name="edge", family="ipv6", limit=100, fib=2, destination=None, offset=None
        )
        for fib in [-1, 65535, True]:
            with self.assertRaises(ToolError):
                await server.call_tool("get_routes", dict(args, fib=fib))
        self.assertEqual(backend.get_routes.await_count, 1)

    async def test_jail_routes_defaults_and_schema(self):
        backend = AsyncMock()
        backend.__aenter__.return_value = backend
        backend.get_jail_routes.return_value = {"routes": []}
        server = create_server(BASE, client_factory=lambda: backend)
        args = {"host_id": "abcd", "jail_name": "edge"}
        await server.call_tool("get_jail_routes", args)
        backend.get_jail_routes.assert_awaited_once_with(
            "abcd", "edge", family="ipv6", limit=100
        )
        for extra in [{"limit": 257}, {"family": "both"}]:
            with self.assertRaises(ToolError):
                await server.call_tool("get_jail_routes", dict(args, **extra))
        self.assertEqual(backend.get_jail_routes.await_count, 1)

    async def test_http_metadata_challenge_and_scope_enforcement(self):
        backend = AsyncMock()
        backend.__aenter__.return_value = backend
        backend.list_hosts.return_value = {"hosts": []}
        backend.run_test_profile.return_value = {"job_id": "42"}
        server = create_server(HTTP, client_factory=lambda: backend)
        app = server.streamable_http_app()
        with patch(
            "jwt.PyJWKClient.get_signing_key_from_jwt",
            return_value=SimpleNamespace(key=self.signer.public_key()),
        ):
            async with (
                app.router.lifespan_context(app),
                httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app),
                    base_url="https://mcp.example",
                    headers={"Accept": "application/json, text/event-stream"},
                ) as http,
            ):
                meta = await http.get("/.well-known/oauth-protected-resource/mcp")
                self.assertEqual(meta.status_code, 200)
                self.assertEqual(meta.json()["resource"], HTTP.resource_url)
                self.assertEqual(meta.json()["authorization_servers"], [HTTP.issuer])
                self.assertEqual(
                    set(meta.json()["scopes_supported"]), {READ_SCOPE, RUN_SCOPE}
                )
                auth = await http.post("/mcp", json={})
                self.assertEqual(auth.status_code, 401)
                self.assertIn(
                    "oauth-protected-resource/mcp", auth.headers["WWW-Authenticate"]
                )
                body = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "run_test_profile",
                        "arguments": {
                            "host_id": "ab1",
                            "jail_name": "qa",
                            "profile": "smoke",
                        },
                    },
                }
                readonly = {"Authorization": "Bearer " + self.token()}
                for headers, expected in [
                    ({"Host": "other.example"}, 421),
                    ({"Origin": "https://other.example"}, 403),
                ]:
                    blocked = await http.post(
                        "/mcp", headers={**readonly, **headers}, json=body
                    )
                    self.assertEqual(blocked.status_code, expected)
                result = await http.post("/mcp", headers=readonly, json=body)
                self.assertEqual(result.status_code, 403)
                challenge = result.headers["WWW-Authenticate"]
                self.assertIn('error="insufficient_scope"', challenge)
                self.assertIn(f'scope="{READ_SCOPE} {RUN_SCOPE}"', challenge)
                self.assertIn("oauth-protected-resource/mcp", challenge)
                backend.run_test_profile.assert_not_awaited()
                operator = {
                    "Authorization": "Bearer " + self.token(f"{READ_SCOPE} {RUN_SCOPE}")
                }
                result = await http.post("/mcp", headers=operator, json=body)
                self.assertFalse(result.json()["result"]["isError"])
                backend.run_test_profile.assert_awaited_once_with(
                    "ab1", "qa", "smoke"
                )

    async def test_readonly_metadata_preserves_the_exact_issuer(self):
        for issuer in [
            "https://issuer.example",
            "https://issuer.example/",
            "https://issuer.example/realm",
        ]:
            settings = replace(HTTP, issuer=issuer, enable_test_runs=False, permissions="read-only")
            app = create_server(settings).streamable_http_app()
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="https://mcp.example"
            ) as http:
                meta = await http.get(
                    "/.well-known/oauth-protected-resource/mcp",
                    headers={"Origin": "https://client.example"},
                )
                self.assertEqual(meta.json()["authorization_servers"], [issuer])
                self.assertEqual(meta.json()["scopes_supported"], [READ_SCOPE])
                self.assertEqual(meta.headers["Access-Control-Allow-Origin"], "*")

    async def test_http_restricted_grants_require_explicit_mode_and_write_scope(self):
        path = "/restconf/data/arcana-console:sdwan/document"
        rule = "PUT " + path
        overrides = {"write_host": "", "write_jail": "", "enable_test_runs": False,
                     "console_rules": (rule,)}
        with self.assertRaises(ConfigError):
            replace(HTTP, **overrides)
        settings = replace(HTTP, permissions="restricted", **overrides)
        calls = []

        def response(request):
            calls.append((request.method, request.url.path))
            return httpx.Response(204)

        app = create_server(
            settings,
            client_factory=lambda: ArcanaClient(
                BASE.base_url, BASE.token, transport=httpx.MockTransport(response)
            ),
        ).streamable_http_app()
        with patch(
            "jwt.PyJWKClient.get_signing_key_from_jwt",
            return_value=SimpleNamespace(key=self.signer.public_key()),
        ):
            async with (
                app.router.lifespan_context(app),
                httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app),
                    base_url="https://mcp.example",
                    headers={"Accept": "application/json, text/event-stream"},
                ) as http,
            ):
                meta = await http.get("/.well-known/oauth-protected-resource/mcp")
                self.assertEqual(meta.json()["scopes_supported"], [READ_SCOPE, "arcana.write"])
                body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                    "name": "console_change",
                    "arguments": {"method": "PUT", "path": path, "confirm": rule},
                }}
                reader = {"Authorization": "Bearer " + self.token()}
                operator = {"Authorization": "Bearer " + self.token(READ_SCOPE + " arcana.write")}
                blocked = await http.post("/mcp", headers=reader, json=body)
                self.assertEqual(blocked.status_code, 403)
                self.assertIn('scope="arcana.read arcana.write"',
                              blocked.headers["WWW-Authenticate"])
                self.assertEqual(calls, [])
                allowed = await http.post("/mcp", headers=operator, json=body)
                self.assertFalse(allowed.json()["result"]["isError"])
                body["params"]["arguments"].update(method="PATCH", confirm="PATCH " + path)
                ungranted = await http.post("/mcp", headers=operator, json=body)
                self.assertTrue(ungranted.json()["result"]["isError"])
                self.assertEqual(calls, [("PUT", path)])

    async def test_stdio_advertises_the_configured_permissions(self):
        import sys

        mutations = {"console_action", "console_change", "console_subscribe",
                     "run_test_profile", "submit_job", "confirm_job", "cancel_job",
                     "rollback_job"}
        builder_reads = {"list_builder_images", "list_bhyve_vms"}
        for env, mode, granted, submission in [
            ({}, "all", mutations, True),
            ({"ARCANA_MCP_PERMISSIONS": "read-only"}, "read-only", set(), False),
            ({"ARCANA_MCP_CONSOLE_RULES": ""}, "restricted", set(), False),
            ({"ARCANA_MCP_ENABLE_TEST_RUNS": "false"}, "all",
             mutations - {"run_test_profile"}, False),
        ]:
            with self.subTest(env=env):
                params = StdioServerParameters(
                    command=sys.executable,
                    args=["-m", "arcana_mcp"],
                    env={
                        "ARCANA_BASE_URL": BASE.base_url,
                        "ARCANA_TOKEN": BASE.token,
                        "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
                        **env,
                    },
                )
                async with (
                    stdio_client(params) as (reader, writer),
                    ClientSession(reader, writer) as session,
                ):
                    await session.initialize()
                    tools = {tool.name: tool for tool in (await session.list_tools()).tools}
                    self.assertEqual(set(tools) & mutations, granted)
                    self.assertEqual({name for name, tool in tools.items()
                                      if not tool.annotations.readOnlyHint}, granted)
                    self.assertTrue({"get_jail", "list_test_jobs", *builder_reads} <= tools.keys())
                    catalog = (await session.call_tool("console_catalog", {})).structuredContent
                    self.assertEqual(catalog["permissions"], mode)
                    self.assertEqual(catalog["grants"], [] if mode == "restricted" else None)
                    self.assertEqual(catalog["jobs"]["typed_tools"], mode == "all")
                    self.assertEqual("get_job" in tools, mode != "restricted")
                    policy = await session.read_resource("arcana://permissions")
                    self.assertEqual(json.loads(policy.contents[0].text)["permissions"], mode)
                    policy = await session.read_resource("arcana://test-policy")
                    self.assertEqual(json.loads(policy.contents[0].text), {
                        "submission_enabled": submission,
                        "host_id": None,
                        "jail_name": None,
                        "submission_scope": None,
                    })
                    prompt = await session.get_prompt(
                        "inspect_jail", {"host_id": "abcd", "jail_name": "edge"}
                    )
                    self.assertIn("jail edge on host abcd", prompt.messages[0].content.text)

    async def test_read_only_uses_safe_console_reads_without_a_grant(self):
        path = "/restconf/data/arcana-console:sdwan/document"
        def response(request):
            self.assertEqual(request.method, "GET")
            self.assertEqual(request.url.path, path)
            return httpx.Response(200, json={"sdwan:document": {}})

        server = create_server(
            replace(BASE, permissions="read-only"),
            client_factory=lambda: ArcanaClient(
                BASE.base_url, BASE.token, transport=httpx.MockTransport(response)
            ),
        )
        _, result = await server.call_tool("console_read", {"path": path})
        self.assertEqual(result["data"], {"sdwan:document": {}})
        with self.assertRaises(ToolError):
            await server.call_tool("console_read", {"path": path, "method": "PUT"})

    async def test_http_console_writes_need_the_write_scope_before_transport(self):
        path = "/restconf/data/arcana-console:sdwan/document"
        action = "/restconf/data/arcana-console:runs/run=42/stop"
        subscription = (
            "/restconf/data/arcana-fleet:fleet/host=a9/"
            "ietf-subscribed-notifications:establish-subscription"
        )
        calls = []

        def response(request):
            calls.append((request.method, request.url.path))
            return httpx.Response(204)

        settings = replace(HTTP, write_host="", write_jail="", enable_test_runs=None)
        server = create_server(
            settings,
            client_factory=lambda: ArcanaClient(
                BASE.base_url, BASE.token, transport=httpx.MockTransport(response)
            ),
        )
        app = server.streamable_http_app()
        with patch(
            "jwt.PyJWKClient.get_signing_key_from_jwt",
            return_value=SimpleNamespace(key=self.signer.public_key()),
        ):
            async with (
                app.router.lifespan_context(app),
                httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app),
                    base_url="https://mcp.example",
                    headers={"Accept": "application/json, text/event-stream"},
                ) as http,
            ):
                meta = await http.get("/.well-known/oauth-protected-resource/mcp")
                self.assertEqual(meta.json()["scopes_supported"],
                                 [READ_SCOPE, "arcana.write", RUN_SCOPE])
                operator = {"Authorization": "Bearer " + self.token(READ_SCOPE + " arcana.write")}
                tests = [
                    ("console_change", {"method": "PUT", "path": path, "confirm": "PUT " + path}),
                    ("console_action", {"path": action, "confirm": "POST " + action}),
                    ("console_subscribe", {"path": subscription, "inputs": {"stream": "NETCONF"}}),
                    ("preview_job", {"host_id": "a9", "changes": [
                        {"service-action": {"service": "sshd", "action": "reload"}}
                    ]}),
                    ("submit_job", {"host_id": "a9", "changes": [
                        {"service-action": {"service": "sshd", "action": "reload"}}
                    ], "confirm": "submit host=a9"}),
                    ("confirm_job", {"host_id": "a9", "job_id": "42",
                                     "confirm": "confirm host=a9/job=42"}),
                    ("cancel_job", {"host_id": "a9", "job_id": "42",
                                    "confirm": "cancel host=a9/job=42"}),
                    ("rollback_job", {"host_id": "a9", "job_id": "42",
                                      "confirm": "rollback host=a9/job=42"}),
                ]
                listed = await http.post("/mcp", headers=operator, json={
                    "jsonrpc": "2.0", "id": 1, "method": "tools/list",
                })
                tools = {tool["name"]: tool for tool in listed.json()["result"]["tools"]}
                for name, arguments in tests:
                    self.assertEqual(tools[name]["_meta"]["securitySchemes"], [
                        {"type": "oauth2", "scopes": [READ_SCOPE, "arcana.write"]},
                    ])
                    for scope in [READ_SCOPE, READ_SCOPE + " " + RUN_SCOPE]:
                        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                "params": {"name": name, "arguments": arguments}}
                        token = {"Authorization": "Bearer " + self.token(scope)}
                        blocked = await http.post("/mcp", headers=token, json=body)
                        self.assertEqual(blocked.status_code, 403, (name, blocked.text))
                        self.assertIn('scope="arcana.read arcana.write"',
                                      blocked.headers["WWW-Authenticate"])
                self.assertEqual(calls, [])
                name, arguments = tests[0]
                body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": name, "arguments": arguments}}
                written = await http.post("/mcp", headers=operator, json=body)
                self.assertFalse(written.json()["result"]["isError"])
                body["params"] = {"name": "run_test_profile", "arguments": {
                    "host_id": "a9", "jail_name": "qa", "profile": "smoke",
                }}
                blocked = await http.post("/mcp", headers=operator, json=body)
                self.assertEqual(blocked.status_code, 403)
                self.assertIn('scope="arcana.read arcana.test.run"',
                              blocked.headers["WWW-Authenticate"])
                body["params"] = {"name": "console_action", "arguments": {
                    "path": "/restconf/data/arcana-fleet:fleet/host=a9/arcana-jobs:submit",
                    "confirm": "POST /restconf/data/arcana-fleet:fleet/host=a9/arcana-jobs:submit",
                }}
                blocked = await http.post("/mcp", headers=operator, json=body)
                self.assertTrue(blocked.json()["result"]["isError"])
                self.assertEqual(calls, [("PUT", path)])

    def test_config_rejects_ambiguous_or_unsafe_permissions(self):
        env = {"ARCANA_BASE_URL": BASE.base_url, "ARCANA_TOKEN": BASE.token}
        pairs = {"ARCANA_MCP_WRITE_HOST": "abcd", "ARCANA_MCP_WRITE_JAIL": "qa"}
        for overrides in [
            {"ARCANA_MCP_PERMISSIONS": ""},
            {"ARCANA_MCP_PERMISSIONS": "typo"},
            {"ARCANA_MCP_PERMISSIONS": "all", "ARCANA_MCP_CONSOLE_RULES": ""},
            {"ARCANA_MCP_PERMISSIONS": "read-only", "ARCANA_MCP_ENABLE_TEST_RUNS": "true"},
            {"ARCANA_MCP_PERMISSIONS": "read-only",
             "ARCANA_MCP_CONSOLE_RULES": "PUT /restconf/data/arcana-console:sdwan/document"},
            {"ARCANA_MCP_ENABLE_TEST_RUNS": ""},
            {"ARCANA_MCP_WRITE_HOST": "abcd"},
            {"ARCANA_MCP_WRITE_HOST": "", "ARCANA_MCP_WRITE_JAIL": ""},
            {"ARCANA_MCP_WRITE_HOST": " ", "ARCANA_MCP_WRITE_JAIL": "qa"},
            {**pairs, "ARCANA_MCP_WRITE_JAIL": ""},
            {**pairs, "ARCANA_MCP_CONSOLE_RULES": "PUT /restconf/data/arcana-console:sdwan/document"},
        ]:
            with self.subTest(overrides=overrides), self.assertRaises(ConfigError):
                Settings.from_env("stdio", {**env, **overrides})


    async def test_live_job_catalog_describes_typed_policy(self):
        server = create_server(BASE, client_factory=lambda: self.fail("unexpected transport"))
        _, result = await server.call_tool("console_catalog", {"search": "run-test-profile"})
        row = next(row for row in result["items"] if row.get("job_kind") == "run-test-profile")
        self.assertTrue(row["typed_job"]["enabled"])
        self.assertFalse(row["typed_job"]["native_supported"])

    async def test_console_schema_validation_withholds_input_values(self):
        server = create_server(BASE, client_factory=lambda: self.fail("unexpected transport"))
        canary = "synthetic-credential"
        with self.assertRaises(ToolError) as error:
            await server.call_tool("console_change", {
                "method": canary, "path": "/restconf/data/example:example",
                "confirm": canary,
            })
        self.assertNotIn(canary, str(error.exception))
