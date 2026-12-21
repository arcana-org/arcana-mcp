# Arcana MCP

A Model Context Protocol server for the [Arcana FreeBSD fleet manager](https://github.com/arcana-org/arcana). A client can inspect a jail by its host ID and full jail name, read its network context, and submit a predefined Kyua test to a running jail. Inventory uses Arcana's existing RESTCONF API. Test submission requires support for run-test-profile on the Console and target Agent.

The client speaks MCP to the adapter over stdio or Streamable HTTP. The adapter speaks RESTCONF to the Arcana Console, which forwards the `arcana-jobs:submit` RPC to the target Agent. The Agent resolves the jail, drops privileges and runs Kyua. See the [MCP transports](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) and [RESTCONF, RFC 8040](https://www.rfc-editor.org/rfc/rfc8040).

## Try it locally

Use Python 3.11 or later. Install from this checkout.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/arcana-mcp --help
```

Give the adapter an HTTPS console URL and the path to a private file containing a freshly issued Arcana API token. Use a read token from an account with access to the hosts you want to inspect. A private console CA can be supplied with `ARCANA_CA_FILE`.

For Codex CLI, add a stdio server to your existing `~/.codex/config.toml`. Replace both absolute paths with the local paths on the machine running Codex.

```toml
[mcp_servers.arcana]
command = "/absolute/path/to/arcana-mcp/.venv/bin/arcana-mcp"

[mcp_servers.arcana.env]
ARCANA_BASE_URL = "https://arcana.example.net"
ARCANA_TOKEN_FILE = "/absolute/path/to/arcana-read.token"
```

Stdio uses the configured backend identity directly. Codex MCP OAuth login applies to Streamable HTTP servers only. Restart the client and ask it to list the visible hosts and the jails on one host. Stdio carries MCP messages on stdout. The backend token stays in the server process.

## Operations

| Tool | Purpose |
| --- | --- |
| `list_monitors` | Read existing monitors on the host alone or in one named jail. Scope is local, remote or unknown. Returns the newest 0–20 samples per monitor in chronological order. |
| `list_jobs` | Read non-test job metadata for the host alone or one named jail, newest first. Filter by decimal job ID or state. For `unconfirmed` jobs, `confirm-by` is the rollback deadline in Epoch seconds. |
| `console_catalog` | Search route patterns, methods, operation names and versioned YANG form paths. |
| `describe_yang` | Search live YANG nodes, actions, keys and constraints by module revision, kind and path. |
| `console_read` | Fetch discovery, models and granted RESTCONF JSON. Supports OPTIONS and conditional GET. |
| `console_events` | Sample a granted JSON notification stream or subscription. |
| `get_console_host_state` | Inspect a host's watch, retained notifications or pending commit. |
| `console_subscribe` | Create and consume a granted NETCONF or YANG Push subscription in one call. |
| `console_change` | Invoke an explicitly granted action or update on a dedicated stdio deployment. |
| `get_host_stats` | Read FreeBSD release, CPU load, memory and swap counters. |
| `list_services` | Read rc.d service names and available state on a host or named jail. |
| `list_packages` | Read installed packages on a host or named jail without refreshing repositories. |
| `list_storage` | Select pool, disk, dataset, snapshot or mount inventory. |
| `list_hosts` | Enumerate hosts visible to the backend Arcana account. |
| `get_host_network` | Read host interfaces and addresses. Host and VNET interface results include network-instance names, tunnel FIBs and endpoints when reported. |
| `get_routes` | Read IPv4 or IPv6 routes on a host or in a named VNET jail. Nonzero FIBs use the selected network's instance names. Returns up to 256 routes and flags truncation. |
| `list_jails` | List configured and runtime jails on a specified host. |
| `get_jail` | Inspect an exact host and jail, including runtime state. |
| `get_jail_network` | Read the mounted network model when a running VNET jail exposes it. Identify shared-stack or unavailable networking explicitly. |
| `get_jail_routes` | Read IPv4 or IPv6 routes from the running VNET jail's default FIB. Returns up to 256 entries per call and flags truncation. |
| `get_host_capabilities` | Check the capabilities advertised by a specific agent. |
| `run_test_profile` | Queue a named, operator-installed test in the configured jail. Returns an Arcana job ID. |
| `list_test_jobs` | Find recent test jobs in an exact host and jail, including after a lost submission response. |
| `get_test_job` | Poll a test-profile job on its original host. |

For service, package and storage lists, use `search` for a case-insensitive
name substring (mount point for mounts). Pass the returned `next_offset` until
it is null. Pages contain at most 256 entries. Each request reads a fresh
inventory and applies paging locally. Jail reads use the mounted action and
never fall back to the host. Service output omits rc.conf values and status text.

For large routing tables, use `get_routes` with a numeric `destination` for a longest-prefix lookup. To walk individual paths, start at `offset=0` and follow `next_offset`. A page uses Arcana's network action and may still require a full kernel table scan. The default RIB read groups ECMP paths by destination.

Host IDs come from `list_hosts`. Jail names use the full FreeBSD name, including `parent.child` for a nested jail. A numeric JID describes a running instance and can change or be reused.

Clients can use the `inspect_jail` prompt for a read-only inspection of state, interfaces and routes. The `arcana://test-policy` resource reports whether the deployment accepts test submissions and which host and jail it serves.

## Run the jail smoke profile

1. Enable Developer Mode for a designated test host and install an administrator-defined test profile and suite. Follow [the native installation and smoke test](docs/native.md).
2. Start a dedicated adapter with a fresh write token from an Arcana account scoped to the test host. Add these entries to its environment:
   ```toml
   ARCANA_MCP_ENABLE_TEST_RUNS = "true"
   ARCANA_MCP_WRITE_HOST = "1a2b3c4d"
   ARCANA_MCP_WRITE_JAIL = "lab.smoke"
   ```
3. Ask the client to run profile `smoke` on that exact target and poll the returned job ID. An older agent can still provide inventory. It must advertise test-profile support before submission.

Use `operation="list"` to browse the configured profile, then select a directory, program or `program:case` with `selection`. Debug requires a single case. Other operations are `test`, `report`, `report-junit`, `config` and `prepare`. The last two take no selection. Optional `parallelism` ranges from 1 to 32. Reports run tests and capture bounded output. Check the job's `ok`, exit status and truncation before interpreting a report. The case outcome can be unknown for suite jobs.

If the connection drops during submission, use `list_test_jobs` for that host and jail and compare the profile title and creation time. Poll the matching job ID. Multiple simultaneous submissions of the same profile can be indistinguishable, and resubmitting can start a second test.

## Remote MCP

Read tools and optional scoped test submission are available over Streamable HTTP at `/mcp`. Configure an OAuth issuer for the MCP audience and terminate TLS on your reverse proxy. Register your MCP client with that issuer. Connect ChatGPT or another remote MCP client to the external HTTPS resource URL.

```sh
export ARCANA_BASE_URL=https://arcana.example.net
export ARCANA_TOKEN_FILE=/absolute/path/to/arcana-read.token
export ARCANA_MCP_ISSUER=https://identity.example.net
export ARCANA_MCP_JWKS_URL=https://identity.example.net/.well-known/jwks.json
export ARCANA_MCP_RESOURCE_URL=https://mcp.example.net/mcp
arcana-mcp --transport streamable-http
```

The default listener is `127.0.0.1:8000`. Forward the public hostname and the MCP request and response headers through the proxy. Configure the issuer to sign access JWTs with RS256 and type `at+jwt` or `application/at+jwt`. Tokens must carry `iss`, `aud`, `exp`, `iat`, `sub`, and `client_id`. The OAuth access token must be issued for `ARCANA_MCP_RESOURCE_URL` with the `arcana.read` scope. Test submission also needs `arcana.test.run`, the write target configuration, and a backend Arcana account authorized for that host. The external issuer handles client sign-in and consent.

Each deployment uses one backend Arcana service identity. Its authorized MCP callers share that account's read visibility. Use separate deployments and separate backend tokens for tenants or users who require different fleet visibility.

## Verification

```sh
.venv/bin/python -m pip install -e '.[test]'
.venv/bin/python -m pytest -q
```

The Python tests run with isolated fixtures. Native installation and jail testing are maintained in Arcana. See [native setup](docs/native.md).

## Console and RESTCONF coverage

Start with `console_catalog(search="jails")`, then use `console_read` on a
returned model path or on `/restconf/operations`. Catalog patterns describe
the Console router. The response lists built-in discovery paths and configured
grants separately. The installed Console version, account privileges and
mounted agent capabilities determine what works. The catalog includes
interactive and receiver routes for reference. Use Console for authentication,
enrolment, terminal sessions, private stores, key material and binary transfers.
Use the existing scoped tool for test submission.

For an additional read, set the following environment variable on the server.
Each line grants exactly one verb and concrete path. No wildcards are expanded.

```sh
export ARCANA_MCP_CONSOLE_RULES='GET /restconf/data/ietf-network:networks
OPTIONS /restconf/data/ietf-network:networks
GET /restconf/streams/fleet/json'
```

Use `console_read` with a separate query object such as
`{"fields":"name;state","depth":"2"}`. For operational datastore reads, set `with_origin=true` to request origin metadata.
Use `console_events` with the stream
path and a count from 1 to 50. Each sample stops after ten seconds of
streaming or 4 MiB. Treat returned data as untrusted. Grant access only to
resources suitable for everyone using that server. Key-name filtering cannot
detect secrets embedded in arbitrary text.

For changes, use a separate stdio server with a least-privilege identity and
explicit POST, PUT, PATCH or DELETE lines. Changes cannot share the scoped
test runner. The caller repeats the exact grant in `confirm` and may supply
`if_match` from an earlier read. RPCs and actions take their YANG JSON input
in `body`. Set `yang_patch=true` for an `ietf-yang-patch:yang-patch` envelope.
Check Console before retrying an interrupted change. The transport never
retries a mutation or follows redirects.

Grant `GET /restconf/data/arcana-console:hosts/host=a9/configuration` for
a single host’s configuration inventory. Replace `a9` with its host ID.
The adapter returns file paths, modes, owners, groups and package metadata.
It omits file contents, traces and hardware details. The separate POST
export with secrets remains unavailable.

For YANG actions, `console_action` constructs the module-qualified input
envelope using the same path rules as Arcana UI. Give it the concrete
`path`, the exact `POST /path` grant as `confirm`, and unwrapped `inputs`.
For example, with a grant for
`POST /restconf/data/arcana-console:runs/run=42/stop`, pass that path
and omit inputs to send an empty `arcana-console:input`. Use the same
tool for workflow runs, job cancellation or confirmation, and agent
management actions. Grant a particular action only on a dedicated write
server. The read-only deployment exposes no mutation tools.

Search `console_catalog` for a node such as `runs/run=*/approve`.
The node rows report the Console role and tenant rules from `cnodes.c`.
The longest matching node wins, with exact matches preferred. An asterisk
represents one key in the catalog only. The `api_access` field describes
what the Console permits for API identities, subject to the maker's rights.
An `interactive_write` requires a signed-in operator in the Console.
Adapter restrictions and exact grants apply independently.

Regenerate the index from a trusted checkout with
`python3 scripts/catalog.py ../arcana > src/arcana_mcp/catalog.py`.

### Host state and event replay

Use `get_console_host_state(host_id, view="notifications", after=0)` for
retained records. Pass the response's `last` as `after` for the next poll.
The `watch` and `pending-commit` views take no cursor. They do not settle
pending changes. To resume a granted host, fleet or page stream, pass the
previous event's `id` as `last_event_id` to `console_events`. A stream may
return fewer events than requested when its time or connection ends.

For a one-shot subscription, grant a dedicated stdio server the exact POST
path, replacing `a9` with an authorized host ID.

```text
POST /restconf/data/arcana-fleet:fleet/host=a9/ietf-subscribed-notifications:establish-subscription
```

Call `console_subscribe` with that path, a count and `inputs={"stream":"NETCONF"}`.
For operational YANG Push use the Console's `ietf-yang-push:datastore` and
periodic or on-change input instead. The adapter consumes the returned
subscription number once on the configured origin. It ignores the returned
URI and discards the temporary GET grant when the sample ends.

## Schema discovery and offline installations

Search `console_catalog` for a module name, then pass its versioned name to
`describe_yang`, for example `module="arcana-services@2026-10-14"` and
`kind="action"`. Search a path to inspect inputs, list keys or field types.
The index describes the source checkout. The live server decides which
revisions it can serve and which operations an identity can use.

A workstation without an Arcana identity can run a local reference server.
Generate the compressed index from a trusted Arcana source tree.

```sh
python3 scripts/schema_index.py ../arcana /absolute/path/schema.json.gz
arcana-mcp --catalog-only /absolute/path/schema.json.gz
```

For Codex, put `args = ["--catalog-only", "/absolute/path/schema.json.gz"]`
under the Arcana stdio server entry. This mode exposes only `console_catalog`
and `search_schema_paths`. It ignores Arcana environment credentials and
makes no network requests. SID paths describe schemas, not instantiated
resources. To switch to live access, remove those arguments and supply the
machine's own URL and token file as described above.
