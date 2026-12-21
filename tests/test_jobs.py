import json

import httpx
import pytest

from arcana_mcp import jobs
from arcana_mcp.client import ArcanaClient, ArcanaError, MAX_RESPONSE
from arcana_mcp.config import Settings
from arcana_mcp.server import create_server

FLEET = "/restconf/data/arcana-fleet:fleet/host=a9"
JOB = FLEET + "/arcana-jobs:jobs/job=42"
INPUT = "arcana-jobs:input"
OUTPUT = "arcana-jobs:output"
SERVICE = {"service-action": {"service": "example", "action": "enable"}}


def client(handler):
    return ArcanaClient("https://console.invalid", "fixture",
                        transport=httpx.MockTransport(handler))


def unpublished(request):
    pytest.fail(f"unexpected network request: {request.method} {request.url.path}")


def metadata(state, jail_name=None, kind="service-action"):
    row = {"id": "42", "kind": kind, "state": state, "created": "1780000000"}
    if jail_name is not None:
        row["jail"] = jail_name
    return httpx.Response(200, json={"arcana-jobs:job": [row]})


async def test_batch_preview_uses_native_ordered_changes_and_omits_raw_trace():
    def handle(req):
        assert (req.method, req.url.path) == ("POST", FLEET + "/arcana-jobs:dry-run")
        assert json.loads(req.content) == {INPUT: {"change": [
            {"service-action": {"service": "example", "action": "enable", "jail": "lab"},
             "safe": True, "safe-wait": 25},
            {"if-address": {"interface": "lo0", "address": "192.0.2.1/32", "jail": "lab"},
             "safe": True, "safe-wait": 25},
        ]}}
        return httpx.Response(200, json={OUTPUT: {"step": [
            {"id": 0, "parent": -1, "kind": "daemon", "status": "ok", "label": "arcana-agent"},
            {"id": 1, "parent": 0, "kind": "exec", "status": "incomplete",
             "label": "ifconfig", "argv": ["ifconfig", "omitted"], "output": "b21pdHRlZA==",
             "error-output": "b21pdHRlZA==", "detail": "omitted"},
        ], "note": ["example: a safe change: kept when it is confirmed within 25 s, else undone"]}})

    async with client(handle) as arcana:
        plan = await jobs.preview(arcana, "a9", [SERVICE, {
            "if-address": {"interface": "lo0", "address": "192.0.2.1/32", "jail": "lab"},
        }], jail_name="lab", safe_timeout=25)
    assert [step["id"] for step in plan["steps"]] == [0, 1]
    assert plan["steps"][1]["kind"] == "exec"
    assert "omitted" not in str(plan) and "b21pdHRlZA==" not in str(plan)
    assert SERVICE == {"service-action": {"service": "example", "action": "enable"}}


async def test_submit_returns_all_rfc7951_ids_in_order():
    def handle(req):
        assert (req.method, req.url.path) == ("POST", FLEET + "/arcana-jobs:submit")
        assert json.loads(req.content) == {INPUT: {"change": [
            SERVICE, {"if-set": {"interface": "lo0", "tunnelfib": 0}},
        ]}}
        return httpx.Response(200, json={OUTPUT: {"id": ["42", "43"]}})

    async with client(handle) as arcana:
        result = await jobs.submit(arcana, "a9", [SERVICE, {
            "if-set": {"interface": "lo0", "tunnelfib": 0},
        }], confirm="submit host=a9")
    assert result["job_ids"] == ["42", "43"]


async def test_submit_passes_a_batch_with_native_image_and_vm_arguments():
    changes = [
        {"poudriere": {"verb": "image", "args": ["jail=build", "name=system", "size=3"]}},
        {"bhyve": {"verb": "create", "args": ["name=guest", "image=system", "cpus=2", "memory=512"]}},
    ]

    def handle(req):
        assert json.loads(req.content) == {INPUT: {"change": changes}}
        return httpx.Response(200, json={OUTPUT: {"id": ["1", "18446744073709551615"]}})

    async with client(handle) as arcana:
        result = await jobs.submit(arcana, "a9", changes, confirm="submit host=a9")
    assert len(result["job_ids"]) == 2


@pytest.mark.parametrize("changes,options", [
    ([], {}),
    ([{"run-test-profile": {"jail": "lab", "profile": "fixture"}}], {"jail_name": "lab"}),
    ([{"arcana-jobs:run-test-profile": {}}], {}),
    ([{"service-action": {"service": "example", "action": "enable", "jail": "other"}}], {"jail_name": "lab"}),
    ([{"service-action": {"service": "example", "action": "enable", "jail": "*"}}], {}),
    ([{"service-action": {"service": "example", "action": "enable", "jail": "lab"}}], {}),
    ([{"reboot": {}}], {"jail_name": "lab"}),
    ([{"poudriere": {"verb": "image", "args": ["jail=build", "name=system", "size=3"]}}],
     {"jail_name": "lab"}),
    ([{"bhyve": {"verb": "start"}}], {}),
    ([{"bhyve": {"verb": "start", "args": ["name="]}}], {}),
    ([{"bhyve": {"verb": "start", "args": ["name=lab;true"]}}], {}),
    ([{"bhyve": {"verb": "create", "args": [
        "name=lab", "image=base", "cpus=5", "memory=512",
    ]}}], {}),
    ([{"bhyve": {"verb": "create", "args": [
        "name=lab", "image=base", "cpus=2", "memory=4097",
    ]}}], {}),
    ([{"poudriere": {"verb": "image"}}], {}),
    ([{"poudriere": {"verb": "image", "args": ["jail=-build", "name=base", "size=16"]}}], {}),
    ([{"poudriere": {"verb": "image", "args": ["jail=build", "name=base", "size=17"]}}], {}),
    ([{"bhyve": {"verb": "start", "args": ["name=lab", "name=other"]}}], {}),
    ([{"sysfile": {"verb": "rc", "text": "arbitrary content"}}], {}),
    ([{"cron": {"verb": "run", "args": ["entry"]}}], {}),
    ([{"wireguard": {"verb": "peer", "interface": "wg0", "preshared-key": "fixture"}}], {}),
    ([{"route": {"destination": "default", "verb": "unsupported"}}], {}),
    ([{"service-action": {"service": "example", "action": "enable"}, "safe": False}], {"safe_timeout": 10}),
    ([{"service-action": {"service": "example", "action": "enable"}, "safe-wait": 10}], {}),
    ([SERVICE], {"safe_timeout": 9}),
    ([SERVICE], {"safe_timeout": 3601}),
])
async def test_unsafe_or_invalid_change_is_refused_before_network(changes, options):
    async with client(unpublished) as arcana:
        with pytest.raises(ArcanaError):
            await jobs.preview(arcana, "a9", changes, **options)


async def test_submit_confirms_the_exact_target():
    async with client(unpublished) as arcana:
        with pytest.raises(ArcanaError):
            await jobs.submit(arcana, "a9", [SERVICE], jail_name="lab",
                              confirm="submit host=a9")


@pytest.mark.parametrize("response", [
    httpx.Response(500),
    httpx.Response(200, json={OUTPUT: {"id": ["42", "42"]}}),
    httpx.Response(200, json={OUTPUT: {"id": [42, 43]}}),
    httpx.Response(200, json={OUTPUT: {"id": ["42", "18446744073709551616"]}}),
    httpx.Response(200, json={OUTPUT: {"id": ["42"]}}),
    httpx.Response(200, content=b"{" * (MAX_RESPONSE + 1),
                   headers={"Content-Type": "application/json"}),
])
async def test_submit_ambiguous_outcome_is_never_retried(response):
    calls = []

    def handle(req):
        calls.append(req.method)
        return response

    async with client(handle) as arcana:
        with pytest.raises(ArcanaError) as error:
            await jobs.submit(arcana, "a9", [SERVICE, SERVICE], confirm="submit host=a9")
    assert error.value.code == "outcome_unknown"
    assert calls == ["POST"]


async def test_submit_timeout_is_never_retried():
    calls = []

    def handle(req):
        calls.append(req.method)
        raise httpx.ReadTimeout("fixture", request=req)

    async with client(handle) as arcana:
        with pytest.raises(ArcanaError) as error:
            await jobs.submit(arcana, "a9", [SERVICE], confirm="submit host=a9")
    assert error.value.code == "outcome_unknown"
    assert calls == ["POST"]


async def test_inspect_reads_one_job_by_id_and_withholds_metadata_outside_projection():
    def handle(req):
        assert (req.method, req.url.path) == ("GET", JOB)
        row = {"id": "42", "kind": "if-state", "state": "unconfirmed", "jail": "lab",
               "confirm-by": "1780000000", "error": "private note", "user": "local account"}
        return httpx.Response(200, json={"arcana-jobs:job": [row]})

    async with client(handle) as arcana:
        result = await jobs.inspect(arcana, "a9", "42", jail_name="lab")
    assert result["state"] == "unconfirmed"
    assert result["confirm-by"] == "1780000000"
    assert "error" not in result and "user" not in result


@pytest.mark.parametrize("invalid_id", ["0", "042", "18446744073709551616", "1/read", 42])
async def test_noncanonical_job_ids_are_refused(invalid_id):
    async with client(unpublished) as arcana:
        with pytest.raises(ArcanaError):
            await jobs.inspect(arcana, "a9", invalid_id)


@pytest.mark.parametrize("state,jail,kind,action", [
    ("done", "lab", "service-action", "rollback"),
    ("queued", "lab", "service-action", "confirm"),
    ("unconfirmed", "other", "service-action", "rollback"),
    ("queued", "lab", "run-test-profile", "cancel"),
])
async def test_lifecycle_checks_current_scope_kind_and_state(state, jail, kind, action):
    def handle(req):
        assert (req.method, req.url.path) == ("GET", JOB)
        return metadata(state, jail, kind)

    async with client(handle) as arcana:
        with pytest.raises(ArcanaError):
            await jobs.transition(arcana, "a9", "42", action, jail_name="lab",
                                  confirm=f"{action} host=a9/jail=lab/job=42")


async def test_rollback_preview_checks_scope_and_uses_uint64_string():
    def handle(req):
        if req.method == "GET":
            assert req.url.path == JOB
            return metadata("unconfirmed", "lab")
        assert req.url.path == FLEET + "/arcana-jobs:dry-run"
        assert json.loads(req.content) == {INPUT: {"undo": "42"}}
        return httpx.Response(200, json={OUTPUT: {}})

    async with client(handle) as arcana:
        plan = await jobs.preview(arcana, "a9", jail_name="lab", job_id="42")
    assert plan["job_id"] == "42"


@pytest.mark.parametrize("action,state,action_path,reply_status", [
    ("cancel", "queued", "/cancel", 200),
    ("cancel", "running", "/cancel", 200),
    ("confirm", "unconfirmed", "/confirm", 204),
    ("rollback", "unconfirmed", "/cancel", 200),
])
async def test_lifecycle_sends_one_native_post_after_scope_check(action, state, action_path, reply_status):
    requests = []

    def handle(req):
        requests.append(req.method)
        if req.method == "GET":
            assert req.url.path == JOB
            return metadata(state, "lab")
        assert (req.method, req.url.path) == ("POST", JOB + action_path)
        assert json.loads(req.content) == {INPUT: {}}
        if reply_status == 204:
            return httpx.Response(204)
        returned_state = "cancelled" if state == "queued" else state
        return httpx.Response(200, json={OUTPUT: {"state": returned_state}})

    async with client(handle) as arcana:
        result = await jobs.transition(arcana, "a9", "42", action, jail_name="lab",
                                       confirm=f"{action} host=a9/jail=lab/job=42")
    assert requests == ["GET", "POST"]
    assert result["acknowledged"] and result["action"] == action
    assert result["status"] == reply_status


async def test_jobs_are_registered_via_mcp():
    server = create_server(Settings("https://console.invalid", "fixture"))
    tools = {tool.name: tool for tool in await server.list_tools()}
    assert {"preview_job", "submit_job", "get_job", "confirm_job",
            "cancel_job", "rollback_job"} <= tools.keys()
    assert tools["preview_job"].annotations.readOnlyHint
    assert tools["submit_job"].annotations.idempotentHint is False


async def test_native_ipv6_ipfw_sysctl_and_storage_changes_are_supported():
    changes = [
        {"ipfw": {"verb": "add", "args": ["500", "allow", "ip6", "from", "2001:db8::/64",
                                         "to", "any", "via", "epair0b"], "live": True},
         "safe": True, "safe-wait": 20},
        {"ipfw": {"verb": "nat64lsn", "args": [
            "lab64", "create", "set", "0", "prefix4", "192.0.2.0/24",
            "prefix6", "64:ff9b::/96",
        ], "live": True}, "safe": True},
        {"sysctl": {"args": ["net.inet6.ip6.forwarding", "1"], "persist": True}},
        {"route": {"destination": "2001:db8:1::/64", "gateway": "2001:db8::1"}},
        {"ipsec": {"verb": "route-address", "conn": "edge", "child": "link",
                   "inner-addresses": ["192.0.2.1/31", "2001:db8::1/127", "fe80::1/64"]}},
        {"zfs": {"verb": "snapshot", "args": ["pool/lab@example"]}},
        {"zpool": {"verb": "add", "args": ["lab", "mirror", "da10", "da11"]}},
        {"ipfw": {"verb": "enable"}},
    ]

    def handle(req):
        assert json.loads(req.content) == {INPUT: {"change": changes}}
        return httpx.Response(200, json={OUTPUT: {"step": [
            {"id": 0, "parent": -1, "kind": "daemon", "status": "ok",
             "label": "arcana-agent"},
        ]}})

    async with client(handle) as arcana:
        result = await jobs.preview(arcana, "a9", changes)
    assert result["preview_available"]
    assert result["changes"][0]["ipfw"]["verb"] == "add"
    assert result["changes"][0]["safe-wait"] == 20
    assert result["changes"][3]["route"]["destination"] == "2001:db8:1::/64"


@pytest.mark.parametrize("changes", [
    [{"ipfw": {"verb": "add", "args": ["500", "allow;true"], "live": True}}],
    [{"zfs": {"verb": "set", "args": ["pool/lab", "keylocation=file:///tmp/key"]}}],
    [{"sysctl": {"args": ["net.local.example", "fixture\nfixture"]}}],
    [{"poudriere": {"verb": "ports-create", "args": [
        "name=lab", "url=https://name@fixture.invalid/repo",
    ]}}],
])
async def test_native_argument_lists_refuse_command_and_secret_payloads(changes):
    async with client(unpublished) as arcana:
        with pytest.raises(ArcanaError):
            await jobs.preview(arcana, "a9", changes)


@pytest.mark.parametrize("reply", [httpx.Response(204), httpx.Response(200, json={OUTPUT: {}})])
async def test_empty_preview_reports_unavailable_steps(reply):
    async with client(lambda req: reply) as arcana:
        result = await jobs.preview(arcana, "a9", [SERVICE])
    assert result["preview_available"] is False
    assert result["steps"] == []


async def test_preview_does_not_treat_a_failed_step_as_validation_success():
    response = httpx.Response(200, json={OUTPUT: {"step": [
        {"id": 0, "parent": -1, "kind": "daemon", "status": "failed", "label": "arcana-agent"},
    ], "note": ["operation: would fail: a state condition"]}})
    async with client(lambda req: response) as arcana:
        result = await jobs.preview(arcana, "a9", [SERVICE])
    assert result["steps"][0]["status"] == "failed"
    assert {"kind": "would_fail"} in result["notes"]


async def test_get_job_trace_is_exactly_scoped_and_withholds_command_output():
    def handle(req):
        if req.method == "GET":
            return metadata("running", "lab")
        assert (req.method, req.url.path) == ("POST", JOB + "/read")
        return httpx.Response(200, json={OUTPUT: {
            "kind": "service-action", "state": "done", "jail": "lab", "step": [
                {"id": 0, "parent": -1, "kind": "exec", "status": "ok", "label": "service",
                 "argv": ["service", "withheld"], "output": "withheld"},
            ],
        }})

    async with client(handle) as arcana:
        result = await jobs.inspect(arcana, "a9", "42", jail_name="lab", include_trace=True)
    assert result["trace_available"]
    assert result["trace_state"] == "done"
    assert result["steps"][0]["label"] == "service"
    assert "withheld" not in str(result)


@pytest.mark.parametrize("reply", [
    httpx.Response(403),
    httpx.Response(200, json={OUTPUT: {"kind": "service-action", "state": "done", "jail": "other"}}),
])
async def test_get_job_trace_omits_unavailable_or_out_of_scope_trace(reply):
    def handle(req):
        return metadata("running", "lab") if req.method == "GET" else reply

    async with client(handle) as arcana:
        result = await jobs.inspect(arcana, "a9", "42", jail_name="lab", include_trace=True)
    assert result["state"] == "running"
    assert result["trace_available"] is False


async def test_mcp_rejects_boolean_safe_timeout():
    server = create_server(Settings("https://console.invalid", "fixture"),
                           client_factory=lambda: client(unpublished))
    with pytest.raises(Exception, match="safe_timeout"):
        await server.call_tool("preview_job", {"host_id": "a9", "changes": [SERVICE],
                                               "safe_timeout": True})


async def test_service_config_set_uses_native_named_records():
    changes = [{"service-config": {"service": "example", "set": [
        {"name": "example_enable", "value": "YES"},
        {"name": "example_listen", "value": "2001:db8::42"},
    ], "unset": ["example_old_option"]}}]

    def handle(req):
        assert json.loads(req.content) == {INPUT: {"change": changes}}
        return httpx.Response(204)

    async with client(handle) as arcana:
        await jobs.preview(arcana, "a9", changes)


@pytest.mark.parametrize("settings", [
    {"set": [{"name": "example_mode", "value": "${HOME}"}]},
    {"set": [{"name": "example_mode", "value": "a'b"}]},
    {"set": [{"name": "example_mode", "value": "a;true"}]},
    {"set": [{"name": "example_command", "value": "/bin/sh"}]},
    {"set": [{"name": "example_mode", "value": "value", "extra": "field"}]},
    {"set": [{"name": "example_mode", "value": "A"}, {"name": "example_mode", "value": "B"}]},
    {"set": [{"name": "example_mode", "value": "A"}], "unset": ["example_mode"]},
    {"set": [{"name": "example_password", "value": "placeholder"}]},
    {"unset": ["example_private_key"]},
    {"unset": ["example_command"]},
    {"unset": ["example_mode", "example_mode"]},
])
async def test_service_config_refuses_raw_shell_private_or_duplicate_variables(settings):
    async with client(unpublished) as arcana:
        with pytest.raises(ArcanaError):
            await jobs.preview(arcana, "a9", [{"service-config": {"service": "example", **settings}}])


async def test_remaining_declarative_storage_and_network_native_arguments():
    changes = [
        {"geom": {"verb": "mirror", "args": ["label", "-v", "labmirror", "da42", "da43"]}},
        {"crash": {"verb": "delete", "args": ["fixture.42.core"]}},
        {"carp": {"verb": "add", "interface": "epair0a", "address": "2001:db8::42/64",
                  "args": ["vhid=9", "advskew=12"]}, "safe": True},
        {"hast": {"verb": "role", "args": ["resource=lab", "role=secondary"]}},
        {"hast": {"verb": "enable", "args": ["enable=yes"]}},
        {"nfs": {"verb": "share", "args": ["dataset=pool/lab", "sharenfs=-ro -network 192.0.2.0/24"]}},
        {"speeder": {"verb": "conf", "args": ["profile=relay", "role=client",
                     "listen=[::1]:51821", "remote=[2001:db8::42]:51821", "fec=6:3,10:4"], "fib": 1}},
        {"speeder": {"verb": "fec", "args": ["profile=relay", "6:3,10:4"]}},
        {"iscsi": {"verb": "enable", "args": ["enable=yes"]}},
        {"smtpd": {"verb": "pause", "args": ["mta"]}},
        {"clamav": {"verb": "mirrors", "args": ["mirror=one.example", "mirror=two.example"]}},
    ]

    def handle(req):
        assert json.loads(req.content) == {INPUT: {"change": changes}}
        return httpx.Response(204)

    async with client(handle) as arcana:
        await jobs.preview(arcana, "a9", changes)


@pytest.mark.parametrize("change,kwargs", [
    ({"bhyve": {"verb": "start", "args": ["name=guest"]}, "safe": True}, {}),
    ({"poudriere": {"verb": "image", "args": ["jail=build", "name=base", "size=3"]}},
     {"safe_timeout": 30}),
    ({"geom": {"verb": "eli", "args": ["setkey", "da42"]}}, {}),
    ({"hast": {"verb": "conf"}}, {}),
    ({"nfs": {"verb": "exports"}}, {}),
    ({"nfs": {"verb": "share", "args": ["dataset=pool/lab", "sharenfs=on"]}}, {"jail_name": "lab"}),
    ({"speeder": {"verb": "conf", "args": [
        "profile=relay", "role=client", "listen=[::1]:42", "remote=[2001:db8::42]:42", "key=fixture",
    ]}}, {}),
    ({"speeder": {"verb": "conf", "args": [
        "profile=relay", "role=client", "listen=[::1]:42", "remote=[2001:db8::42]:42", "extra=-a",
    ]}}, {}),
])
async def test_native_adapter_withholds_secret_or_unsupported_operations(change, kwargs):
    async with client(unpublished) as arcana:
        with pytest.raises(ArcanaError):
            await jobs.preview(arcana, "a9", [change], **kwargs)


def test_job_catalog_policy_describes_the_same_native_limits():
    assert {"set", "unset"} <= set(jobs.job_policy("service-config")["native_fields"])
    assert "eli" in jobs.job_policy("geom")["withheld_verbs"]
    assert "exports" in jobs.job_policy("nfs")["withheld_verbs"]
    assert {"share"} <= set(jobs.job_policy("nfs")["supported_verbs"])
    assert jobs.job_policy("run-test-profile")["native_supported"] is False
    assert {"safe_unavailable": ["image"]}.items() <= jobs.job_policy("poudriere").items()


async def test_preview_reports_failures_beyond_the_output_cap():
    def handle(req):
        if req.method == "GET":
            return metadata("unconfirmed")
        steps = [{"id": i, "parent": -1, "kind": "daemon", "status": "ok"} for i in range(100)]
        steps.append({"id": 100, "parent": -1, "kind": "daemon", "status": "failed"})
        notes = ["note"] * 100 + ["job: the undo would fail: suppressed detail"]
        return httpx.Response(200, json={OUTPUT: {"step": steps, "note": notes}})

    async with client(handle) as arcana:
        plan = await jobs.preview(arcana, "a9", job_id="42")
    assert len(plan["steps"]) == len(plan["notes"]) == 100
    assert plan["steps_truncated"] and plan["notes_truncated"]
    assert plan["failed_steps"] == plan["failure_notes"] == 1
    assert plan["would_fail"] and "suppressed detail" not in str(plan)
