"""Process-level settings. Each server has one Arcana service identity."""

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from . import console

Transport = Literal["stdio", "streamable-http"]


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
    enable_test_runs: bool = False
    write_host: str = ""
    write_jail: str = ""
    console_rules: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _https_url(self.base_url, "ARCANA_BASE_URL")
        if not self.token or any(c.isspace() for c in self.token):
            raise ConfigError("Set one valid ARCANA_TOKEN or ARCANA_TOKEN_FILE")
        if self.transport not in {"stdio", "streamable-http"}:
            raise ConfigError("Unsupported MCP transport")
        if self.enable_test_runs and not (self.write_host and self.write_jail):
            raise ConfigError(
                "Test submission requires ARCANA_MCP_WRITE_HOST and ARCANA_MCP_WRITE_JAIL"
            )
        if bool(self.write_host) != bool(self.write_jail):
            raise ConfigError(
                "Supply both ARCANA_MCP_WRITE_HOST and ARCANA_MCP_WRITE_JAIL"
            )
        for rule in self.console_rules:
            method, _, path = rule.partition(" ")
            try:
                handler, methods = console.route(path)
            except console.ArcanaError:
                raise ConfigError("Invalid ARCANA_MCP_CONSOLE_RULES path") from None
            if method not in methods or console.restricted(path, method):
                raise ConfigError("Unsupported Console grant")
            if method not in ("GET", "OPTIONS") and (
                self.transport != "stdio" or self.write_host or self.enable_test_runs
            ):
                raise ConfigError("Use a separate stdio deployment for Console changes")
        if self.transport == "streamable-http":
            _https_url(self.issuer, "ARCANA_MCP_ISSUER")
            _https_url(self.jwks_url, "ARCANA_MCP_JWKS_URL")
            _https_url(self.resource_url, "ARCANA_MCP_RESOURCE_URL", loopback_http=True)
            if urlsplit(self.resource_url).path != "/mcp":
                raise ConfigError("ARCANA_MCP_RESOURCE_URL must have path /mcp")
        if not self.bind_host or not 1 <= self.port <= 65535:
            raise ConfigError("Set a valid ARCANA_MCP_BIND_HOST and ARCANA_MCP_PORT")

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
        enable = env.get("ARCANA_MCP_ENABLE_TEST_RUNS", "false").lower()
        if enable not in {"true", "false"}:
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
            enable_test_runs=enable == "true",
            write_host=env.get("ARCANA_MCP_WRITE_HOST", ""),
            console_rules=tuple(
                line.strip() for line in env.get("ARCANA_MCP_CONSOLE_RULES", "").splitlines()
                if line.strip()
            ),
            write_jail=env.get("ARCANA_MCP_WRITE_JAIL", ""),
        )
