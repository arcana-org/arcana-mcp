"""Process-level settings. Each server has one Arcana service identity."""

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from . import console
from .client import ArcanaError, _host, _jail

Transport = Literal["stdio", "streamable-http"]
Permissions = Literal["all", "read-only", "restricted"]


class ConfigError(ValueError):
    """A startup error safe to display on stderr."""


def _https_url(value: str, name: str, *, loopback_http: bool = False) -> str:
    try:
        url = urlsplit(value)
        port = url.port
        local = url.hostname in {"127.0.0.1", "localhost", "::1"}
        valid = bool(
            url.hostname
            and url.username is None
            and url.password is None
            and not url.query
            and not url.fragment
            and port != 0
            and (
                url.scheme == "https"
                or (loopback_http and local and url.scheme == "http")
            )
            and not any(c.isspace() for c in value)
        )
    except ValueError:
        valid = False
    if not valid:
        raise ConfigError(
            f"{name} must be an HTTPS URL without user information, query, or fragment"
        )
    return value


@dataclass(frozen=True, slots=True)
class Settings:
    base_url: str
    token: str = field(repr=False)
    ca_file: str | None = None
    transport: Transport = "stdio"
    bind_host: str = "127.0.0.1"
    port: int = 8000
    issuer: str = ""
    jwks_url: str = ""
    resource_url: str = ""
    enable_test_runs: bool | None = None
    write_host: str = ""
    write_jail: str = ""
    console_rules: tuple[str, ...] | None = None
    permissions: Permissions | None = None

    def __post_init__(self) -> None:
        _https_url(self.base_url, "ARCANA_BASE_URL")
        if not self.token or any(c.isspace() for c in self.token):
            raise ConfigError("Set one valid ARCANA_TOKEN or ARCANA_TOKEN_FILE")
        if self.transport not in {"stdio", "streamable-http"}:
            raise ConfigError("Unsupported MCP transport")
        if self.permissions not in (None, "all", "read-only", "restricted"):
            raise ConfigError("ARCANA_MCP_PERMISSIONS must be all, read-only, or restricted")
        if self.permissions == "all" and self.console_rules is not None:
            raise ConfigError("Use ARCANA_MCP_CONSOLE_RULES with restricted or read-only permissions")
        if self.enable_test_runs is not None and type(self.enable_test_runs) is not bool:
            raise ConfigError("ARCANA_MCP_ENABLE_TEST_RUNS must be true or false")
        if bool(self.write_host) != bool(self.write_jail):
            raise ConfigError(
                "Supply both ARCANA_MCP_WRITE_HOST and ARCANA_MCP_WRITE_JAIL"
            )
        if self.write_host:
            try:
                _host(self.write_host)
                _jail(self.write_jail)
            except ArcanaError:
                raise ConfigError("Set a valid host ID and named jail for the test target") from None
        if self.permission_mode == "read-only" and self.enable_test_runs:
            raise ConfigError("Test submission requires writable MCP permissions")
        if self.permission_mode == "restricted" and self.enable_test_runs and not self.write_host:
            raise ConfigError(
                "Test submission requires ARCANA_MCP_WRITE_HOST and ARCANA_MCP_WRITE_JAIL"
            )
        for rule in self.console_rules or ():
            method, _, path = rule.partition(" ")
            try:
                console.route(path, method)
            except console.ArcanaError:
                raise ConfigError("Invalid ARCANA_MCP_CONSOLE_RULES method or path") from None
            if console.restricted(path, method):
                raise ConfigError("Unsupported Console grant")
            if method in console.READ_METHODS:
                continue
            if self.permission_mode == "read-only":
                raise ConfigError("Read-only permissions require GET or OPTIONS grants")
            if self.write_host:
                raise ConfigError("Use a separate deployment for Console changes and scoped tests")
            if self.transport == "streamable-http" and self.permissions != "restricted":
                raise ConfigError("HTTP Console grants require ARCANA_MCP_PERMISSIONS=restricted")
        if self.transport == "streamable-http":
            _https_url(self.issuer, "ARCANA_MCP_ISSUER")
            _https_url(self.jwks_url, "ARCANA_MCP_JWKS_URL")
            _https_url(self.resource_url, "ARCANA_MCP_RESOURCE_URL", loopback_http=True)
            if urlsplit(self.resource_url).path != "/mcp":
                raise ConfigError("ARCANA_MCP_RESOURCE_URL must have path /mcp")
        if not self.bind_host or not 1 <= self.port <= 65535:
            raise ConfigError("Set a valid ARCANA_MCP_BIND_HOST and ARCANA_MCP_PORT")

    @property
    def permission_mode(self) -> Permissions:
        if self.permissions is not None:
            return self.permissions
        if self.console_rules is not None or self.write_host:
            return "restricted"
        return "all"

    @property
    def console_grants(self) -> tuple[str, ...] | None:
        if self.permission_mode == "restricted":
            return self.console_rules or ()
        return self.console_rules

    @property
    def console_writes_enabled(self) -> bool:
        return self.permission_mode == "all" or any(
            not rule.startswith(("GET ", "OPTIONS ")) for rule in self.console_rules or ()
        )

    @property
    def test_runs_enabled(self) -> bool:
        if self.permission_mode == "read-only":
            return False
        if self.enable_test_runs is not None:
            return self.enable_test_runs
        return self.permission_mode == "all"

    @classmethod
    def from_env(
        cls, transport: Transport, env: Mapping[str, str] | None = None
    ) -> "Settings":
        env = os.environ if env is None else env
        token = env.get("ARCANA_TOKEN", "")
        path = env.get("ARCANA_TOKEN_FILE", "")
        if token and path:
            raise ConfigError("Set only one of ARCANA_TOKEN and ARCANA_TOKEN_FILE")
        if path:
            try:
                token = Path(path).read_text(encoding="utf-8").strip()
            except (OSError, UnicodeError):
                raise ConfigError("Cannot read ARCANA_TOKEN_FILE") from None
        write_host, write_jail = env.get("ARCANA_MCP_WRITE_HOST"), env.get("ARCANA_MCP_WRITE_JAIL")
        if (write_host is not None or write_jail is not None) and not (write_host and write_jail):
            raise ConfigError("Supply both ARCANA_MCP_WRITE_HOST and ARCANA_MCP_WRITE_JAIL")
        flag = env.get("ARCANA_MCP_ENABLE_TEST_RUNS")
        enable = flag.lower() if flag is not None else None
        if enable not in (None, "true", "false"):
            raise ConfigError("ARCANA_MCP_ENABLE_TEST_RUNS must be true or false")
        try:
            port = int(env.get("ARCANA_MCP_PORT", "8000"))
        except ValueError:
            raise ConfigError("ARCANA_MCP_PORT must be an integer") from None
        return cls(
            base_url=env.get("ARCANA_BASE_URL", ""),
            token=token,
            ca_file=env.get("ARCANA_CA_FILE") or None,
            transport=transport,
            bind_host=env.get("ARCANA_MCP_BIND_HOST", "127.0.0.1"),
            port=port,
            issuer=env.get("ARCANA_MCP_ISSUER", ""),
            jwks_url=env.get("ARCANA_MCP_JWKS_URL", ""),
            resource_url=env.get("ARCANA_MCP_RESOURCE_URL", ""),
            enable_test_runs=None if enable is None else enable == "true",
            write_host=write_host or "",
            console_rules=tuple(
                line.strip() for line in env["ARCANA_MCP_CONSOLE_RULES"].splitlines()
                if line.strip()
            ) if "ARCANA_MCP_CONSOLE_RULES" in env else None,
            permissions=env.get("ARCANA_MCP_PERMISSIONS"),
            write_jail=write_jail or "",
        )
