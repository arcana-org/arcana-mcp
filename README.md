# Arcana MCP

A Model Context Protocol server for the
[Arcana FreeBSD fleet manager](https://github.com/arcana-org/arcana).
Inspect hosts, jails and networks, work with supported Console resources,
and preview, submit and monitor native Arcana jobs.

MCP clients connect over stdio or Streamable HTTP. The adapter speaks
RESTCONF to the Arcana Console, which forwards mounted operations to the
selected Agent. For a configured Kyua profile, the Agent resolves the
named jail, drops privileges and runs the configured test process.
See the [MCP transport specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
and [RESTCONF, RFC 8040](https://www.rfc-editor.org/rfc/rfc8040).

## Try it locally

Use Python 3.11 or later. Install from this checkout.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/arcana-mcp --help
```

Give the adapter an HTTPS Console URL and the path to a private file
containing an Arcana API token. Set `ARCANA_CA_FILE` if the Console uses
a private CA. Add this example to your existing `~/.codex/config.toml`
and replace the absolute paths.

```toml
[mcp_servers.arcana]
command = "/absolute/path/to/arcana-mcp/.venv/bin/arcana-mcp"

[mcp_servers.arcana.env]
ARCANA_BASE_URL = "https://arcana.example.net"
ARCANA_TOKEN_FILE = "/absolute/path/to/arcana.token"
```

Stdio uses the configured Arcana identity directly. MCP OAuth applies to
Streamable HTTP. After restarting the client, call `list_hosts` and use a
returned host ID with `list_jails`. For inventory-only access, add
`ARCANA_MCP_PERMISSIONS = "read-only"` to the environment block.

## Permissions

Stdio and Streamable HTTP default to `all` when neither exact rules nor a
legacy test target is configured. The backend Arcana identity's applicable
roles, tenant access and host permissions still govern each request.

| `ARCANA_MCP_PERMISSIONS` | Effective adapter access |
| --- | --- |
| `all` | Eligible Console paths and actions, typed jobs and configured test profiles. This mode uses the adapter's built-in restrictions. |
| `read-only` | Read tools and eligible Console GET and OPTIONS requests. An optional set of exact read grants narrows generic Console access. |
| `restricted` | Built-in discovery, YANG reads, selected host state and typed inventory. Exact grants enable additional Console requests. Test submission requires an explicit opt-in and target. |

Set `ARCANA_MCP_PERMISSIONS=read-only` to retain an inventory-only
deployment after upgrading. Set `ARCANA_MCP_ENABLE_TEST_RUNS=false` to
disable test submissions in the selected mode. An explicit
`ARCANA_MCP_CONSOLE_RULES` value, including an empty one, or a complete
`ARCANA_MCP_WRITE_HOST` / `ARCANA_MCP_WRITE_JAIL` pair selects restricted
mode when permissions are omitted. A scoped test target and exact Console
write grants require separate deployments.

Read `arcana://permissions` or call `console_catalog` to inspect active
permissions, grants and HTTP scopes. A null `grants` value means the
selected mode has no exact path list. The `arcana://test-policy` resource
reports whether test submission is enabled and which target, if any, is
pinned by this server.

## Operations

| Tool | Purpose |
| --- | --- |
| `list_hosts`, `get_host_capabilities`, `get_host_stats` | Discover visible hosts, Agent capabilities, and FreeBSD hardware and performance counters. |
| `list_jails`, `get_jail` | List configured and runtime jails or read one exact host and jail. |
| `get_host_network`, `get_jail_network` | Read interfaces and addresses. The jail tool identifies shared-stack or unavailable networking. |
| `get_routes`, `get_jail_routes` | Read host or named VNET jail routes. The dedicated jail tool reads the default FIB. |
| `list_services`, `list_packages`, `list_storage` | Read rc.d, installed package, disk, ZFS and filesystem inventory. |
| `list_monitors` | Read host or jail monitors and the newest 0–20 samples per monitor, in chronological order. |
| `list_jobs`, `get_job` | Read ordinary jobs by host or named jail and decimal job ID. Job details can include a projected trace. |
| `preview_job`, `submit_job` | Dry-run or queue native Arcana changes for one host or jail. |
| `confirm_job`, `cancel_job`, `rollback_job` | Request a job transition based on its observed state. |
| `list_builder_images`, `list_bhyve_vms` | Read published Poudriere disk image metadata and managed bhyve guest state on one host. |
| `console_catalog`, `describe_yang` | Search Console routes, roles, operations, models and job kinds, or inspect live versioned YANG nodes. |
| `console_read`, `console_events` | Fetch eligible Console resources or sample a JSON notification stream. |
| `get_console_host_state` | Inspect watch statistics, retained notifications, pending commit, drift or subscription state. |
| `console_action`, `console_change`, `console_subscribe` | Invoke eligible YANG actions and changes, or establish and sample a subscription. |
| `run_test_profile`, `list_test_jobs`, `get_test_job` | Queue a configured Kyua profile and find or poll its job. |

For service, package and storage lists, `search` matches a case-insensitive
name substring or a mount point. Follow `next_offset` until it is null.
Each request reads fresh inventory and pages locally. Jail reads use the
selected mount. Service output omits rc.conf assignment values and status
text.

Host IDs come from `list_hosts`. Jail names use the full FreeBSD name,
including `parent.child` for a nested jail. A numeric JID can change or be
reused. The `inspect_jail` prompt uses read tools to review a jail's state,
interfaces and routes.

For large routing tables, use `get_routes` with a numeric `destination`
for a longest-prefix lookup. Start at `offset=0` to walk individual paths
using `next_offset`. A page can require a full kernel table scan. The
default RIB read groups ECMP paths by destination.

### Published images and managed guests

Call `list_builder_images(host_id="a9")` for published image names, build
jails, versions, architectures, sizes, checksums and publication state.
Call `list_bhyve_vms(host_id="a9")` for managed guest names, backing images,
CPU and memory allocations, disk sizes and observed runtime state. Both
actions operate on the host and reject a named jail. The image's `jail`
field is its Poudriere build jail.

The tools sort by name and return up to 256 items per page. Follow
`next_offset` until it is null. Byte counts use decimal strings. A guest's
`state="running"` reports the monitor and VMM instance. Use `booted=true`
to verify that the guest signalled boot completion. The adapter omits
`booted` when the Agent omits it.

The catalog was built from Arcana revision `26101eb3`, which adds
Poudriere images and managed bhyve guests to Arcana `main` at
`78869741`. These inventories and job verbs require the corresponding
Console and Agent support. Older Agents continue to serve the inventory
and job operations they implement.

### Native jobs

Use `console_catalog(search="if-address")` to look up a job kind and
`describe_yang` on `arcana-jobs@2026-10-14` for its live schema. The
catalog gives workflow fields and their native YANG names. For example,
`route_name` becomes the YANG leaf-list `route-name` in a typed change.
Supply an ordered array of objects with one job kind per object and use
`jail_name` to select one jail. Omit it to target the host. Preview and
submission tools are available in `all` mode.

To check a change on a lab jail, pass this object to `preview_job`.

```json
{
  "host_id": "a9",
  "jail_name": "lab",
  "changes": [
    {"if-address": {"interface": "lo0", "address": "2001:db8::42/128"}}
  ],
  "safe_timeout": 30
}
```

Inspect the projected steps and notes for `would_fail` and check
`preview_available` before relying on the result. Preview and submission
evaluate the change separately. After checking the scope and change, use
the same request with `submit_job` and
`confirm="submit host=a9/jail=lab"`. For a host job, use
`confirm="submit host=a9"`. The submission returns a decimal string ID
for each queued change in order. Poll each ID with `get_job` using the
original scope and set `include_trace=true` to inspect its projected
steps when needed. A queued job can fail during execution.

#### Build an image and manage a guest

These job examples target a lab host with the image and bhyve actions.
Replace the host ID and argument values with the intended lab resources.
The image job's `jail` argument selects the registered Poudriere build
jail, and `size` is in GiB. Image and bhyve jobs use the host scope and
ordinary mode, with `safe` and `safe_timeout` omitted.

Pass this object to `preview_job`. When the preview succeeds, add
`"confirm": "submit host=a9"` and use `submit_job` to queue the image job.

```json
{
  "host_id": "a9",
  "changes": [
    {"poudriere": {"verb": "image", "args": ["jail=sample-build", "name=lab-image", "size=4"]}}
  ]
}
```

Poll the returned ID with `get_job` until the image job completes
successfully, then check `list_builder_images(host_id="a9")` for the
published image. Create the guest in a separate job using that image.
Preview this request and submit it with the same host confirmation.

```json
{
  "host_id": "a9",
  "changes": [
    {"bhyve": {"verb": "create", "args": ["name=lab-vm", "image=lab-image", "cpus=1", "memory=512"]}}
  ]
}
```

After creation succeeds, preview and submit a separate change with
`{"bhyve":{"verb":"start","args":["name=lab-vm"]}}`. Check the start job
and use `list_bhyve_vms(host_id="a9")` to observe runtime and boot status.
The `stop` and `remove` verbs take the same `name` argument. Wait for
a successful stop and verify the guest is stopped before requesting
removal of its managed disk.

#### Confirm, cancel and roll back

For reversible changes that support safe mode, `safe_timeout` sets a
window of 10–3600 seconds. An `unconfirmed` job reports its
`confirm-by` deadline in Epoch seconds. Use `confirm_job` to keep it
before the deadline, for example with
`confirm="confirm host=a9/jail=lab/job=42"`. Use the same target form with
`cancel` or `rollback` when requesting those actions. Cancellation can
remove a queued job or request cancellation of a running job. Cancellation
or rollback can request immediate undo of an unconfirmed safe job.
To preview undo, pass that `job_id` to `preview_job` in place of
`changes`. After a transition acknowledges the request, check the job's
observed state.

If a mutation reports `outcome_unknown`, use Arcana, `list_jobs` and
`get_job` to inspect the target before retrying. The adapter never
retries mutations automatically. Typed native jobs accept supported
declarative changes. Use the Console for raw commands, private fields
and interactive operations, and `run_test_profile` for configured tests.

### Run the jail smoke profile

Enable Developer Mode and install the selected profile and suite on a
designated test host. See [native installation and smoke testing](docs/native.md).

Use a write token from an Arcana account authorized for the target. For a
dedicated adapter pinned to one host and jail, add these environment
entries.

```toml
ARCANA_MCP_PERMISSIONS = "restricted"
ARCANA_MCP_ENABLE_TEST_RUNS = "true"
ARCANA_MCP_WRITE_HOST = "1a2b3c4d"
ARCANA_MCP_WRITE_JAIL = "lab.smoke"
```

Call `run_test_profile` with `profile="smoke"` and poll the returned ID.
The Console and Agent must support `run-test-profile`, and the Agent must
advertise it before the adapter submits a job. Use `operation="list"` to
browse the chosen profile and pass a directory, program or
`program:case` as `selection`. Debug requires a single case.
Other operations include `test`, `report`, `report-junit`, `config`
and `prepare`. The last two take no selection. Optional `parallelism`
ranges from 1 to 32. Check job success, exit status and truncation before
interpreting a report. The test case outcome can be unknown for suite jobs.

If the connection drops during submission, use `list_test_jobs` on that
host and jail and compare profile titles and creation times. Poll the
matching ID. Simultaneous runs of one profile can be indistinguishable.

## Remote MCP

Streamable HTTP serves MCP at `/mcp`. Configure an OAuth issuer for the
MCP audience, terminate TLS on the reverse proxy and register your MCP
client with that issuer. This example exposes read tools.

```sh
export ARCANA_BASE_URL=https://arcana.example.net
export ARCANA_TOKEN_FILE=/absolute/path/to/arcana-read.token
export ARCANA_MCP_ISSUER=https://identity.example.net
export ARCANA_MCP_JWKS_URL=https://identity.example.net/.well-known/jwks.json
export ARCANA_MCP_RESOURCE_URL=https://mcp.example.net/mcp
export ARCANA_MCP_PERMISSIONS=read-only
arcana-mcp --transport streamable-http
```

The default listener is `127.0.0.1:8000`. Forward the public hostname and
MCP request and response headers through the proxy. Configure the issuer
to sign access JWTs with RS256 and type `at+jwt` or
`application/at+jwt`. Tokens carry `iss`, `aud`, `exp`, `iat`, `sub`
and `client_id`. The audience is `ARCANA_MCP_RESOURCE_URL`.

| Calling tool | Required scopes |
| --- | --- |
| Catalog and inventory reads | `arcana.read` |
| Console writes, actions and subscriptions, and native job previews and mutations | `arcana.read` and `arcana.write` |
| Test submission | `arcana.read` and `arcana.test.run` |

The permission mode must expose the tool, and the backend Arcana account
must be authorized for the action. For exact Console write grants on HTTP,
set `ARCANA_MCP_PERMISSIONS=restricted` explicitly. Each deployment uses
one backend service identity and its authenticated MCP callers share that
account's visibility. Set up separate deployments when callers need
different fleet visibility.

## Console and RESTCONF coverage

Start with `console_catalog(search="jails")` and use `console_read` on
a returned model path or on `/restconf/operations`. The installed Console
version, account privileges and mounted Agent capabilities determine
which request works. Authentication, enrolment, terminal sessions,
private stores, secrets and binary transfers require their Console
interfaces. The catalog includes interactive and receiver routes for
reference.

To restrict generic Console access, grant each additional method and
concrete path on one line.

```sh
export ARCANA_MCP_PERMISSIONS=restricted
export ARCANA_MCP_CONSOLE_RULES='GET /restconf/data/ietf-network:networks
OPTIONS /restconf/data/ietf-network:networks
GET /restconf/streams/fleet/json'
```

Use `console_read` with a separate query object such as
`{"fields":"name;state","depth":"2"}` and use `with_origin=true` for
origin metadata on operational datastore reads. `console_events` samples
1–50 events and stops after ten seconds of streaming or 4 MiB. Returned
Arcana data can contain untrusted text.

Use `console_change` for eligible POST, PUT, PATCH and DELETE requests.
Give it the exact method and path in `confirm`, and optionally an ETag
from a previous read in `if_match`. For an RPC or action, put the YANG
JSON input envelope in `body`. For a YANG patch, set `yang_patch=true`
with an `ietf-yang-patch:yang-patch` envelope. Use `console_action` for
YANG actions with unwrapped `inputs` and exact `POST /path` confirmation.
For example, use `POST /restconf/data/arcana-console:runs/run=42/stop`
to invoke a permitted workflow stop with no input members. Native job
submission and preview use their typed tools.

Applicable Console writes accept specific warning tags as
`query={"arcana-accept":"rc-conf-files"}`. Supply a tag only after
reviewing the reported warning and deciding to accept it for that change.
The query can list up to eight explicitly selected tags separated by
commas. In a typed native job, use the kind's `accept` leaf-list when the
schema provides it.

A host's configuration inventory uses
`GET /restconf/data/arcana-console:hosts/host=a9/configuration`.
The adapter returns the format-1 manifest's file paths, modes, owners and
groups, and package metadata. It withholds file contents, traces and
hardware details. The Console handles the separate export with secrets.

Search `console_catalog` for a node such as `runs/run=*/approve`.
Node rows report the Console role, tenant and API access rules from
`cnodes.c`. The longest matching node wins and an exact match takes
precedence. An asterisk represents one key in the catalog. An
`interactive_write` requires a signed-in Console operator.

### Host state and event replay

Use `get_console_host_state(host_id="a9", view="notifications", after=0)`
and pass the response's `last` value as `after` for the next poll.
Watch and pending commit views use no cursor. In restricted mode, drift
and subscription state need their own exact GET grants. To resume a host,
fleet or page stream, pass the previous event's `id` as `last_event_id`
to `console_events`.

For a one-shot subscription in restricted mode, grant the concrete POST
path for the selected host.

```text
POST /restconf/data/arcana-fleet:fleet/host=a9/ietf-subscribed-notifications:establish-subscription
```

Call `console_subscribe` with that path, a count and
`inputs={"stream":"NETCONF"}`. To sample YANG Push, use the Console's
`ietf-yang-push:datastore` and periodic or on-change input. The adapter
consumes only the returned subscription number on the configured origin,
ignores the returned URI and discards the temporary GET access when the
sample ends.

## Schema discovery and offline installations

Search `console_catalog` for a module name and use the versioned name
with `describe_yang`. For example, `module="arcana-services@2026-10-14"`
and `kind="action"` finds its live action definitions.

Regenerate the catalog from a trusted Arcana checkout. The script uses
the route and role tables, operation registry, YANG revisions and the
Arcana job registry's `awk` generator.

```sh
python3 scripts/catalog.py ../arcana > src/arcana_mcp/catalog.py
```

To use a local reference server without a Console identity, generate a
compressed SID path index from a trusted checkout.

```sh
python3 scripts/schema_index.py ../arcana /absolute/path/schema.json.gz
arcana-mcp --catalog-only /absolute/path/schema.json.gz
```

For Codex, put `args = ["--catalog-only", "/absolute/path/schema.json.gz"]`
under the Arcana stdio server entry. This mode exposes `console_catalog`
and `search_schema_paths`. It reads local schema data without credentials
or network access. SID schema paths name model nodes and their revisions.
Use live discovery for instantiated resources.

## Verification

```sh
.venv/bin/python -m pip install -e '.[test]'
.venv/bin/python -m pytest -q
```

The Python tests run with isolated fixtures. Native installation and jail
testing are maintained in Arcana. See [native setup](docs/native.md).
