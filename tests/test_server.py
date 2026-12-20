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
    write_host="host1",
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

    def test_test_runs_require_a_single_target(self):
        with self.assertRaises(ConfigError):
            replace(BASE, enable_test_runs=True)
        with self.assertRaises(ConfigError):
            replace(BASE, write_host="host1")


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
        bad = {"host_id": "host1", "jail_name": "unrelated", "profile": "smoke"}
        with self.assertRaises(ToolError):
            await server.call_tool("run_test_profile", bad)
        client.run_test_profile.assert_not_awaited()
        await server.call_tool("run_test_profile", dict(bad, jail_name="qa"))
        client.run_test_profile.assert_awaited_once_with("host1", "qa", "smoke")
        await server.call_tool("get_test_job", {"host_id": "host1", "job_id": "23"})
        client.get_test_job.assert_awaited_once_with("host1", "23", expected_jail="qa")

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
                            "host_id": "host1",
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
                    "host1", "qa", "smoke"
                )

    async def test_readonly_metadata_preserves_the_exact_issuer(self):
        for issuer in [
            "https://issuer.example",
            "https://issuer.example/",
            "https://issuer.example/realm",
        ]:
            settings = replace(HTTP, issuer=issuer, enable_test_runs=False)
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

    async def test_default_stdio_server_initializes_and_advertises_read_only_tools(
        self,
    ):
        import sys

        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "arcana_mcp"],
            env={
                "ARCANA_BASE_URL": BASE.base_url,
                "ARCANA_TOKEN": BASE.token,
                "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
            },
        )
        async with (
            stdio_client(params) as (reader, writer),
            ClientSession(reader, writer) as session,
        ):
            await session.initialize()
            tools = (await session.list_tools()).tools
            self.assertEqual(
                {tool.name for tool in tools},
                {
                    "get_console_host_state",
                    "get_host_stats",
                    "list_services",
                    "list_packages",
                    "list_storage",
                    "describe_yang",
                    "console_catalog",
                    "console_read",
                    "console_events",
                    "list_hosts",
                    "get_host_capabilities",
                    "list_monitors",
                    "list_jobs",
                    "get_host_network",
                    "get_routes",
                    "list_jails",
                    "get_jail",
                    "get_jail_network",
                    "get_jail_routes",
                    "list_test_jobs",
                    "get_test_job",
                },
            )
            self.assertTrue(all(tool.annotations.readOnlyHint for tool in tools))
            policy = await session.read_resource("arcana://test-policy")
            self.assertIn('"submission_enabled": false', policy.contents[0].text)
            prompt = await session.get_prompt(
                "inspect_jail", {"host_id": "abcd", "jail_name": "edge"}
            )
            self.assertIn("jail edge on host abcd", prompt.messages[0].content.text)
            self.assertIn("get_jail_routes", prompt.messages[0].content.text)
