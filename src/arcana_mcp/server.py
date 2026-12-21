"""MCP tools for one Arcana installation, over stdio or OAuth-protected HTTP."""

import argparse
import asyncio
import gzip
import json
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

import jwt
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.routes import (
    build_resource_metadata_url,
    cors_middleware,
)
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ContentBlock, ToolAnnotations
from pydantic import AnyHttpUrl, Field, ValidationError
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse
from starlette.routing import Route

from . import builder, console, jobs
from .client import ArcanaClient, ArcanaError
from .config import ConfigError, Settings

READ_SCOPE = "arcana.read"
WRITE_SCOPE = "arcana.write"
RUN_SCOPE = "arcana.test.run"


class AccessTokenVerifier:
    """Accept RS256 OAuth access tokens for this resource from the configured issuer."""

    def __init__(self, settings: Settings):
        self.issuer = settings.issuer
        self.resource = settings.resource_url
        # Signature claims use the configured audience. The SDK uses a normalized URL.
        self.sdk_resource = str(AnyHttpUrl(self.resource))
        self.keys = jwt.PyJWKClient(settings.jwks_url, timeout=5)

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            header = jwt.get_unverified_header(token)
            if header.get("alg") != "RS256" or header.get("typ", "").lower() not in {
                "at+jwt",
                "application/at+jwt",
            }:
                return None
            key = await asyncio.to_thread(self.keys.get_signing_key_from_jwt, token)
            claims = jwt.decode(
                token,
                key.key,
                algorithms=["RS256"],
                issuer=self.issuer,
                audience=self.resource,
                options={"require": ["iss", "aud", "exp", "iat", "sub", "client_id"]},
            )
            scope = claims.get("scope", "")
            if (
                not isinstance(scope, str)
                or not isinstance(claims["client_id"], str)
                or not claims["client_id"]
            ):
                return None
            return AccessToken(
                token=token,
                client_id=claims["client_id"],
                scopes=scope.split(),
                expires_at=int(claims["exp"]),
                resource=self.sdk_resource,
                subject=claims["sub"],
            )
        except (jwt.PyJWTError, TypeError, ValueError, OverflowError, AttributeError):
            return None


class ArcanaMCP(FastMCP):
    deployment: Settings

    async def call_tool(
        self, name: str, arguments: dict[str, Any]
    ) -> Sequence[ContentBlock] | dict[str, Any]:
        try:
            return await super().call_tool(name, arguments)
        except ToolError as error:
            # FastMCP includes the submitted value in Pydantic validation errors.
            if (name.startswith("console_") or name == "get_console_host_state") and isinstance(
                error.__cause__, ValidationError
            ):
                raise ToolError("Invalid Console tool arguments.") from None
            raise

    def streamable_http_app(self) -> Starlette:
        auth = self.settings.auth
        if auth is None or auth.resource_server_url is None:
            raise ConfigError("Configure MCP OAuth before enabling HTTP")
        app = super().streamable_http_app()
        metadata_url = build_resource_metadata_url(auth.resource_server_url)
        path = urlsplit(str(metadata_url)).path

        scopes = [READ_SCOPE]
        if self.deployment.console_writes_enabled:
            scopes.append(WRITE_SCOPE)
        if self.deployment.test_runs_enabled:
            scopes.append(RUN_SCOPE)

        # OAuth identifiers are compared as strings. The SDK's AnyHttpUrl
        # normalizes a bare-origin issuer by appending "/" during serialization.
        async def metadata(request):
            return JSONResponse(
                {
                    "resource": self.deployment.resource_url,
                    "authorization_servers": [self.deployment.issuer],
                    "scopes_supported": scopes,
                    "bearer_methods_supported": ["header"],
                },
                headers={"Cache-Control": "public, max-age=3600"},
            )

        methods = ["GET", "OPTIONS"]
        route = Route(path, cors_middleware(metadata, methods), methods=methods)
        app.router.routes[:] = [
            r for r in app.router.routes if getattr(r, "path", None) != path
        ] + [route]

        if len(scopes) > 1:

            async def challenge_scope(request, call_next):
                response = await call_next(request)
                missing = getattr(request.state, "arcana_missing_scope", None)
                if missing is not None:
                    challenge = (
                        f'Bearer error="insufficient_scope", scope="{READ_SCOPE} {missing}", '
                        f'resource_metadata="{metadata_url}"'
                    )
                    return JSONResponse(
                        {"error": "insufficient_scope"},
                        status_code=403,
                        headers={"WWW-Authenticate": challenge},
                    )
                return response

            app.add_middleware(BaseHTTPMiddleware, dispatch=challenge_scope)

        return app


def create_catalog_server(index_path: Path) -> FastMCP:
    """Local reference mode. Does not load a service identity or create an HTTP client."""
    try:
        with gzip.open(index_path, "rt", encoding="utf-8") as source:
            index = json.load(source)
    except (OSError, EOFError, ValueError):
        raise ConfigError("Cannot read the offline Arcana schema index") from None
    if not isinstance(index, dict) or not index or not all(
        isinstance(paths, list) and all(isinstance(path, str) for path in paths)
        for paths in index.values()
    ):
        raise ConfigError("Invalid offline Arcana schema index")
    server = FastMCP("Arcana", instructions=(
        "Offline Arcana reference only. No live host access or mutations. "
        "Schema paths describe the source checkout and may differ from deployed versions."
    ))
    local = ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                            idempotentHint=True, openWorldHint=False)

    @server.tool(annotations=local)
    async def console_catalog(
        search: Annotated[str, Field(max_length=128)] = "",
        offset: Annotated[int, Field(ge=0)] = 0,
        limit: Annotated[int, Field(ge=1, le=100)] = 25,
    ) -> dict[str, Any]:
        """Search route and YANG references offline. No requests can be executed."""
        result = console.catalog(search, offset, limit, ())
        for item in result["items"]:
            item.pop("default_read", None)
            item.pop("tool", None)
        return {"mode": "offline", "items": result["items"], "total": result["total"],
                "next_offset": result["next_offset"]}

    @server.tool(annotations=local)
    async def search_schema_paths(
        search: Annotated[str, Field(min_length=1, max_length=256)],
        module: str | None = None,
        offset: Annotated[int, Field(ge=0)] = 0,
        limit: Annotated[int, Field(ge=1, le=100)] = 25,
    ) -> dict[str, Any]:
        """Search offline SID schema paths. Optional module is name@revision."""
        matches = [{"module": name, "path": path}
                   for name, paths in index.items() if module is None or module == name
                   for path in paths if search.casefold() in path.casefold()]
        return {"mode": "offline", **console.page(matches, offset, limit)}

    return server


def create_server(
    settings: Settings, *, client_factory: Callable[[], ArcanaClient] | None = None
) -> ArcanaMCP:
    """Create a server without connecting to Arcana or the authorization server."""
    auth = verifier = security = None
    if settings.transport == "streamable-http":
        auth = AuthSettings(
            issuer_url=AnyHttpUrl(settings.issuer),
            resource_server_url=AnyHttpUrl(settings.resource_url),
            required_scopes=[READ_SCOPE],
            validate_token_resource=True,
        )
        verifier = AccessTokenVerifier(settings)
        public = urlsplit(settings.resource_url)
        security = TransportSecuritySettings(
            allowed_hosts=[public.netloc],
            allowed_origins=[f"{public.scheme}://{public.netloc}"],
        )
    server = ArcanaMCP(
        "Arcana",
        instructions=(
            "Manage the FreeBSD fleet and its jails within the Arcana service identity's access. "
            "Use console_catalog to discover the deployment policy, Console routes and job kinds. "
            "Check the target and confirm the intended mutation. Prefer typed job tools for "
            "preview, submission and job transitions. Inspect accepted jobs for their outcome. "
            "Use run_test_profile for an administrator-defined jail test."
        ),
        host=settings.bind_host,
        port=settings.port,
        auth=auth,
        token_verifier=verifier,
        transport_security=security,
        stateless_http=True,
        json_response=True,
    )
    server.deployment = settings
    factory = client_factory or (
        lambda: ArcanaClient(
            settings.base_url,
            settings.token,
            verify=settings.ca_file or True,
        )
    )
    read_only = ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    )
    submit = ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=True,
        idempotentHint=False,
        openWorldHint=True,
    )

    def require_access(scope: str | None = None) -> None:
        if auth is None:
            return
        token = get_access_token()
        if token is None or READ_SCOPE not in token.scopes:
            raise ToolError(f"Missing required scope {READ_SCOPE}")
        if scope is not None and scope not in token.scopes:
            # JSON transport waits for the tool result before sending HTTP headers.
            try:
                request = server.get_context().request_context.request
            except ValueError:
                request = None
            if request is not None:
                request.state.arcana_missing_scope = scope
            raise ToolError(f"Missing required scope {scope}")

    def scope_meta(scope: str) -> dict[str, Any] | None:
        if auth is None:
            return None
        return {"securitySchemes": [{"type": "oauth2", "scopes": [READ_SCOPE, scope]}]}

    async def call(
        method: str, *args: str, **kwargs: str | int | None
    ) -> dict[str, Any]:
        require_access()
        try:
            async with factory() as client:
                return await getattr(client, method)(*args, **kwargs)
        except ArcanaError as error:
            raise ToolError(f"{error.code}: {error.message}") from None

    rules = settings.console_grants
    typed_jobs = settings.permission_mode == "all"
    read_jobs = settings.permission_mode != "restricted"

    async def console_call(method, path, **options):
        require_access(None if method in console.READ_METHODS else WRITE_SCOPE)
        try:
            async with factory() as client:
                return await console.request(client, rules, method, path, **options)
        except ArcanaError as error:
            raise ToolError(f"{error.code}: {error.message}") from None

    def permissions() -> dict[str, Any]:
        token = get_access_token() if auth is not None else None
        read_scope = READ_SCOPE if auth else None
        write_scope = WRITE_SCOPE if auth and settings.console_writes_enabled else None
        run_scope = RUN_SCOPE if auth and settings.test_runs_enabled else None
        return {
            "permissions": settings.permission_mode,
            "grants": None if rules is None else list(rules),
            "console_writes_enabled": settings.console_writes_enabled,
            "scopes": {"read": read_scope, "write": write_scope, "test_submission": run_scope},
            "caller_scopes": [
                scope for scope in (read_scope, write_scope, run_scope)
                if scope is not None and token is not None and scope in token.scopes
            ] if auth else None,
            "jobs": {
                "typed_tools": typed_jobs,
                "read_tools": ["get_job"] if read_jobs else [],
                "preview_tool": "preview_job" if typed_jobs else None,
                "write_tools": ["submit_job", "confirm_job", "cancel_job", "rollback_job"]
                if typed_jobs else [],
                "preview_scope": write_scope if typed_jobs else None,
                "withheld_change_kinds": sorted(jobs.WITHHELD_KINDS) if typed_jobs else [],
                "withheld_change_fields": sorted(jobs.WITHHELD_FIELDS) if typed_jobs else [],
            },
            "test_submission": {
                "enabled": settings.test_runs_enabled,
                "host_id": settings.write_host or None,
                "jail_name": settings.write_jail or None,
            },
        }

    @server.resource("arcana://permissions", mime_type="application/json")
    def permission_policy() -> str:
        """Read the adapter's policy, exact grants, and effective OAuth scopes."""
        require_access()
        return json.dumps(permissions())

    @server.tool(annotations=read_only)
    async def console_catalog(
        search: Annotated[str, Field(max_length=128)] = "",
        offset: Annotated[int, Field(ge=0)] = 0,
        limit: Annotated[int, Field(ge=1, le=100)] = 25,
    ) -> dict[str, Any]:
        """Search Console route patterns and YANG operations. Check grants before calling."""
        require_access()
        result = console.catalog(search, offset, limit, rules)
        for row in result["items"]:
            if "job_kind" in row:
                row["typed_job"] = {"enabled": typed_jobs, **jobs.job_policy(row["job_kind"])}
        return {**result, **permissions()}

    @server.tool(annotations=read_only)
    async def describe_yang(
        module: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_.-]{0,63}@[0-9]{4}-[0-9]{2}-[0-9]{2}$")],
        search: Annotated[str, Field(max_length=256)] = "",
        kind: Literal["container", "list", "leaf", "leaf-list", "anydata", "anyxml",
                      "rpc", "action", "input", "choice", "case"] | None = None,
        offset: Annotated[int, Field(ge=0)] = 0,
        limit: Annotated[int, Field(ge=1, le=50)] = 10,
    ) -> dict[str, Any]:
        """Inspect live YANG fields, keys, constraints and actions by module@revision."""
        result = await console_call("GET", f"/yang/{module}.json")
        try:
            return {"module": module, **console.schema_nodes(
                result.get("data"), search, kind, offset, limit
            )}
        except ArcanaError as error:
            raise ToolError(f"{error.code}: {error.message}") from None

    @server.tool(annotations=read_only)
    async def console_read(
        path: str = "/restconf",
        method: Literal["GET", "OPTIONS"] = "GET",
        query: dict[str, str] | None = None,
        if_none_match: str | None = None,
        with_origin: bool = False,
    ) -> dict[str, Any]:
        """Read discovery, /yang/module@revision.json, or a granted RESTCONF resource."""
        return await console_call(method, path, query=query, etag=if_none_match,
                                  with_origin=with_origin)

    @server.tool(annotations=read_only)
    async def console_events(
        path: str, count: Annotated[int, Field(ge=1, le=50)] = 5,
        query: dict[str, str] | None = None,
        last_event_id: str | None = None,
    ) -> dict[str, Any]:
        """Sample a granted JSON stream or subscription for up to ten seconds."""
        return await console_call("GET", path, events=count, query=query,
                                  last_event_id=last_event_id)

    @server.tool(annotations=read_only)
    async def get_console_host_state(
        host_id: Annotated[str, Field(pattern=r"^[0-9a-f]{1,16}$")],
        view: Literal["watch", "notifications", "pending-commit", "drift", "subscription"],
        after: Annotated[int, Field(ge=0, le=18446744073709551615)] | None = None,
    ) -> dict[str, Any]:
        """Read watch statistics, pending commit, drift, subscription state or notifications."""
        if after is not None and view != "notifications":
            raise ToolError("Only notification records use an after cursor.")
        path = f"/restconf/data/arcana-console:hosts/host={host_id}/{view}"
        query = {"after": str(after)} if after is not None else None
        return await console_call("GET", path, query=query)

    if typed_jobs or any(rule.startswith("POST ") and console.SUBSCRIPTION.fullmatch(rule[5:])
                         for rule in rules or ()):
        @server.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False,
                                                 idempotentHint=False, openWorldHint=True),
                     meta=scope_meta(WRITE_SCOPE))
        async def console_subscribe(
            path: str, inputs: dict[str, Any],
            count: Annotated[int, Field(ge=1, le=50)] = 5,
        ) -> dict[str, Any]:
            """Establish and sample a permitted NETCONF or operational YANG Push subscription."""
            require_access(WRITE_SCOPE)
            try:
                async with factory() as client:
                    return await console.subscribe(client, rules, path, inputs, count)
            except ArcanaError as error:
                raise ToolError(f"{error.code}: {error.message}") from None

    if typed_jobs or any(rule.startswith(console.ACTION_GRANT_PREFIXES)
                         for rule in rules or ()):
        @server.tool(annotations=submit, meta=scope_meta(WRITE_SCOPE))
        async def console_action(
            path: str, confirm: str, inputs: dict[str, Any] | None = None,
            query: dict[str, str] | None = None, if_match: str | None = None,
        ) -> dict[str, Any]:
            """Invoke an action or RPC with unwrapped inputs and exact POST confirmation.

            Pass warning tags in query["arcana-accept"] to acknowledge them explicitly.
            """
            require_access(WRITE_SCOPE)
            if confirm != f"POST {path}" or (rules is not None and confirm not in rules):
                raise ToolError("Confirm the exact granted POST path.")
            try:
                body = console.action_body(path, inputs)
            except ArcanaError as error:
                raise ToolError(error.message) from None
            return await console_call("POST", path, body=body, query=query, etag=if_match)

    if settings.console_writes_enabled:
        @server.tool(annotations=submit, meta=scope_meta(WRITE_SCOPE))
        async def console_change(
            method: Literal["POST", "PUT", "PATCH", "DELETE"],
            path: str,
            confirm: str,
            body: dict[str, Any] | None = None,
            query: dict[str, str] | None = None,
            if_match: str | None = None,
            yang_patch: bool = False,
        ) -> dict[str, Any]:
            """Apply a change or RPC and confirm with the exact 'METHOD /path' string.

            Pass warning tags in query["arcana-accept"] to acknowledge them explicitly.
            """
            require_access(WRITE_SCOPE)
            if confirm != f"{method} {path}":
                raise ToolError("Confirm the exact method and path.")
            return await console_call(method, path, query=query, etag=if_match,
                                      body=body, yang_patch=yang_patch)

    @server.tool(annotations=read_only)
    async def list_hosts() -> dict[str, Any]:
        """List FreeBSD hosts visible to this server's Arcana identity."""
        return await call("list_hosts")

    @server.tool(annotations=read_only)
    async def get_host_capabilities(host_id: str) -> dict[str, Any]:
        """Read the agent version and capabilities for an inventoried host."""
        return await call("get_host_capabilities", host_id)

    @server.tool(annotations=read_only)
    async def get_host_stats(host_id: str) -> dict[str, Any]:
        """Read FreeBSD version, hardware, boot time, CPU load, memory and swap."""
        return await call("get_host_stats", host_id)

    @server.tool(annotations=read_only)
    async def list_services(
        host_id: str, jail_name: str | None = None, search: str = "",
        offset: Annotated[int, Field(ge=0)] = 0,
        limit: Annotated[int, Field(ge=1, le=256)] = 50,
    ) -> dict[str, Any]:
        """List host or jail rc.d services by name, excluding configuration values."""
        return await call("inventory", host_id, "service", jail_name=jail_name,
                          search=search, offset=offset, limit=limit)

    @server.tool(annotations=read_only)
    async def list_packages(
        host_id: str, jail_name: str | None = None, search: str = "",
        offset: Annotated[int, Field(ge=0)] = 0,
        limit: Annotated[int, Field(ge=1, le=256)] = 50,
    ) -> dict[str, Any]:
        """List installed packages by name on a host or jail without refreshing repositories."""
        return await call("inventory", host_id, "package", jail_name=jail_name,
                          search=search, offset=offset, limit=limit)

    @server.tool(annotations=read_only)
    async def list_storage(
        host_id: str, kind: Literal["pool", "disk", "dataset", "snapshot", "mount"] = "pool",
        search: str = "", offset: Annotated[int, Field(ge=0)] = 0,
        limit: Annotated[int, Field(ge=1, le=256)] = 50,
    ) -> dict[str, Any]:
        """Read disk, ZFS and filesystem inventory by name or mount point."""
        return await call("inventory", host_id, kind, search=search, offset=offset, limit=limit)

    @server.tool(annotations=read_only)
    async def list_jails(host_id: str) -> dict[str, Any]:
        """List the running and configured jails on one host."""
        return await call("list_jails", host_id)

    @server.tool(annotations=read_only)
    async def get_jail(host_id: str, jail_name: str) -> dict[str, Any]:
        """Read operational and configuration details for a named jail."""
        return await call("get_jail", host_id, jail_name)

    @server.tool(annotations=read_only)
    async def get_host_network(host_id: str) -> dict[str, Any]:
        """Read host interfaces, addresses, network bindings and tunnel details."""
        return await call("get_host_network", host_id)

    @server.tool(annotations=read_only)
    async def get_routes(
        host_id: str,
        jail_name: str | None = None,
        family: Literal["ipv4", "ipv6"] = "ipv6",
        limit: Annotated[int, Field(ge=1, le=256)] = 100,
        fib: Annotated[int, Field(strict=True, ge=0, le=65534)] = 0,
        destination: str | None = None,
        offset: Annotated[int, Field(strict=True, ge=0, le=4294967295)] | None = None,
    ) -> dict[str, Any]:
        """Read host or VNET routes. Prefer destination for a longest match on large tables. Use offset=0 to page through individual paths."""
        return await call(
            "get_routes", host_id, jail_name=jail_name, family=family, limit=limit,
            fib=fib, destination=destination, offset=offset,
        )

    @server.tool(annotations=read_only)
    async def get_jail_network(host_id: str, jail_name: str) -> dict[str, Any]:
        """Read the named jail's network inventory and VNET status."""
        return await call("get_jail_network", host_id, jail_name)

    @server.tool(annotations=read_only)
    async def get_jail_routes(
        host_id: str,
        jail_name: str,
        family: Literal["ipv4", "ipv6"] = "ipv6",
        limit: Annotated[int, Field(ge=1, le=256)] = 100,
    ) -> dict[str, Any]:
        """Read routes in the named VNET jail's default FIB for one address family."""
        return await call(
            "get_jail_routes", host_id, jail_name, family=family, limit=limit
        )

    @server.tool(annotations=read_only)
    async def list_monitors(
        host_id: str,
        jail_name: str | None = None,
        limit: Annotated[int, Field(ge=1, le=100)] = 25,
        samples: Annotated[int, Field(ge=0, le=20)] = 5,
    ) -> dict[str, Any]:
        """Read existing monitors for the host alone or one named jail. Missing scope is unknown."""
        return await call("list_monitors", host_id, jail_name=jail_name, limit=limit, samples=samples)

    @server.tool(annotations=read_only)
    async def list_jobs(
        host_id: str,
        jail_name: str | None = None,
        limit: Annotated[int, Field(ge=1, le=100)] = 25,
        state: Literal["queued", "running", "done", "cancelled", "unconfirmed"] | None = None,
        job_id: str | None = None,
    ) -> dict[str, Any]:
        """Read non-test jobs for the host alone or one jail. Use unconfirmed for rollback deadlines in Epoch seconds."""
        return await call(
            "list_jobs", host_id, jail_name=jail_name, limit=limit, state=state, job_id=job_id
        )

    @server.tool(annotations=read_only)
    async def list_test_jobs(
        host_id: str,
        jail_name: str,
        limit: Annotated[int, Field(ge=1, le=100)] = 25,
    ) -> dict[str, Any]:
        """List recent test jobs in one jail, newest first, to recover a job ID after an interrupted submission."""
        if settings.write_host and (host_id, jail_name) != (
            settings.write_host,
            settings.write_jail,
        ):
            raise ToolError("Test jobs are restricted to the configured target")
        return await call("list_test_jobs", host_id, jail_name, limit=limit)

    @server.tool(annotations=read_only)
    async def get_test_job(host_id: str, job_id: str) -> dict[str, Any]:
        """Read a jail test job's status. An ordinary Arcana job is outside this tool's scope."""
        if settings.write_host and host_id != settings.write_host:
            raise ToolError("Test jobs are restricted to the configured target")
        return await call(
            "get_test_job", host_id, job_id, expected_jail=settings.write_jail or None
        )

    if settings.test_runs_enabled:

        @server.tool(annotations=submit, meta=scope_meta(RUN_SCOPE))
        async def run_test_profile(
            host_id: str,
            jail_name: str,
            profile: str,
            operation: Literal["debug", "list", "config", "prepare", "test", "report", "report-junit"] = "debug",
            selection: Annotated[str, Field(max_length=255)] | None = None,
            parallelism: Annotated[int, Field(strict=True, ge=1, le=32)] | None = None,
        ) -> dict[str, Any]:
            """Queue an administrator-defined test profile in a named jail and return its job ID."""
            require_access(RUN_SCOPE)
            if settings.write_host and (host_id, jail_name) != (settings.write_host, settings.write_jail):
                raise ToolError(
                    "Test submissions are restricted to the configured host and jail"
                )
            options = {}
            if operation != "debug":
                options["operation"] = operation
            if selection is not None:
                options["selection"] = selection
            if parallelism is not None:
                options["parallelism"] = parallelism
            return await call("run_test_profile", host_id, jail_name, profile, **options)

    @server.resource("arcana://test-policy", mime_type="application/json")
    def test_policy() -> str:
        """Discover whether this deployment offers test submission and which jail it targets."""
        require_access()
        return json.dumps(
            {
                "submission_enabled": settings.test_runs_enabled,
                "host_id": settings.write_host or None,
                "jail_name": settings.write_jail or None,
                "submission_scope": RUN_SCOPE
                if auth and settings.test_runs_enabled
                else None,
            }
        )

    @server.prompt()
    def inspect_jail(
        host_id: Annotated[str, Field(pattern=r"^[0-9a-f]{1,8}$")],
        jail_name: Annotated[
            str, Field(pattern=r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$")
        ],
    ) -> str:
        """Inspect one jail's state, addresses, and routing with read-only tools."""
        require_access()
        return (
            f"Inspect jail {jail_name} on host {host_id} using get_jail and get_host_capabilities. "
            "Summarize its observed state. If it is a running VNET jail, use get_jail_network "
            "and get_jail_routes for IPv4 and IPv6 to report its interfaces and default routes. "
            "Identify missing data or truncated results. Use read-only tools throughout."
        )

    if read_jobs:
        jobs.register(server, factory, require_access, read_only, submit, WRITE_SCOPE,
                      writable=typed_jobs, scope_meta=scope_meta)
    builder.register(server, factory, require_access, read_only)
    return server


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--transport", choices=["stdio", "streamable-http"], default="stdio"
    )
    parser.add_argument("--catalog-only", type=Path, metavar="INDEX.json.gz",
                        help="Serve a local schema index over stdio without network access")
    args = parser.parse_args()
    try:
        if args.catalog_only is not None:
            if args.transport != "stdio":
                parser.error("--catalog-only requires stdio")
            create_catalog_server(args.catalog_only).run("stdio")
            return
        settings = Settings.from_env(args.transport)
        server = create_server(settings)
    except ConfigError as error:
        parser.error(str(error))
    server.run(settings.transport)


if __name__ == "__main__":
    main()
