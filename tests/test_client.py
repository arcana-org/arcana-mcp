import base64
import json

import httpx
import pytest

from arcana_mcp.client import (
    FLEET,
    MAX_RESPONSE,
    MAX_TEST_OUTPUT,
    ArcanaClient,
    ArcanaError,
)

HOST = FLEET + "/host=a9"
JAIL_PATH = HOST + "/arcana-jails:jails/jail=qa.child"
CAPS_PATH = HOST + "/arcana-host:host/agent"
JOB_PATH = HOST + "/arcana-jobs:jobs/job=18446744073709551615"
JOB_ID = "18446744073709551615"
CAPS = {"arcana-host:agent": {"feature": ["run-test-profile"], "version": "0.1", "developer-mode": True}}
JAIL = {"name": "qa.child", "vnet": True, "state": "running", "lne": "qa.child"}
JOB = {
    "id": JOB_ID,
    "state": "done",
    "kind": "run-test-profile",
    "jail": "qa.child",
    "ok": True,
}


def client(responses):
    expected = iter(responses)

    async def respond(request):
        method, path, reply = next(expected)
        assert request.method == method
        assert request.url.host == "arcana.test"
        assert request.url.path == path
        assert request.headers["Authorization"] == "Bearer sample"
        assert request.headers["Accept"] == "application/yang-data+json"
        if callable(reply):
            return reply(request)
        if isinstance(reply, httpx.Response):
            return reply
        return httpx.Response(200, json=reply)

    return ArcanaClient(
        "https://arcana.test", "sample", transport=httpx.MockTransport(respond)
    )


@pytest.mark.asyncio
async def test_inventory_filters_and_validates():
    secret = {"name": "boot-secret", "value": ["example"]}
    rows = [dict(JAIL, param=[secret])]
    async with client(
        [
            (
                "GET",
                FLEET,
                {
                    "arcana-fleet:fleet": {
                        "host": [{"id": "a9", "name": "lab", "other": "x"}]
                    }
                },
            ),
            (
                "GET",
                HOST + "/arcana-jails:jails",
                {"arcana-jails:jails": {"jail": rows}},
            ),
            ("GET", JAIL_PATH, {"arcana-jails:jail": rows}),
        ]
    ) as api:
        assert await api.list_hosts() == {"hosts": [{"id": "a9", "name": "lab"}]}
        assert (await api.list_jails("a9"))["jails"] == [JAIL]
        assert (await api.get_jail("a9", "qa.child"))["jail"] == JAIL


@pytest.mark.asyncio
async def test_network_is_a_read_of_the_named_vnet():
    path = (
        HOST + "/ietf-logical-network-element:logical-network-elements/"
        "logical-network-element=qa.child/root/ietf-interfaces:interfaces"
    )
    async with client(
        [
            ("GET", JAIL_PATH, {"arcana-jails:jail": [JAIL]}),
            (
                "GET",
                path,
                {
                    "ietf-interfaces:interfaces": {
                        "interface": [
                            {
                                "name": "vtnet0",
                                "oper-status": "up",
                                "ietf-ip:ipv4": {
                                    "address": [
                                        {
                                            "ip": "192.0.2.5",
                                            "prefix-length": 24,
                                            "secret": True,
                                        }
                                    ]
                                },
                                "statistics": {},
                            }
                        ]
                    }
                },
            ),
        ]
    ) as api:
        result = await api.get_jail_network("a9", "qa.child")
        assert result["jail_name"] == "qa.child"
        assert result["interfaces"] == [
            {
                "name": "vtnet0",
                "oper-status": "up",
                "ipv4": [{"ip": "192.0.2.5", "prefix-length": 24}],
                "ipv6": [],
            }
        ]


@pytest.mark.asyncio
async def test_shared_stack_never_reads_host_interfaces():
    row = {**JAIL, "vnet": False, "ip6": ["2001:db8::1"]}
    async with client([("GET", JAIL_PATH, {"arcana-jails:jail": [row]})]) as api:
        result = await api.get_jail_network("a9", "qa.child")
        assert result["interfaces"] == []
        assert result["ip6"] == ["2001:db8::1"]


@pytest.mark.asyncio
async def test_write_uses_one_typed_job_and_returns_uint64_as_string():
    def queued(request):
        assert request.headers["Content-Type"] == "application/yang-data+json"
        assert json.loads(request.content) == {
            "arcana-jobs:input": {
                "change": [
                    {"run-test-profile": {"jail": "qa.child", "profile": "0-smoke"}}
                ]
            }
        }
        return httpx.Response(200, json={"arcana-jobs:output": {"id": [JOB_ID]}})

    async with client(
        [
            ("GET", CAPS_PATH, CAPS),
            ("GET", JAIL_PATH, {"arcana-jails:jail": [JAIL]}),
            ("POST", HOST + "/arcana-jobs:submit", queued),
        ]
    ) as api:
        assert await api.run_test_profile("a9", "qa.child", "0-smoke") == {
            "host_id": "a9",
            "jail_name": "qa.child",
            "profile": "0-smoke",
            "job_id": JOB_ID,
        }


@pytest.mark.asyncio
async def test_legacy_agent_and_stopped_jail_never_receive_submission():
    async with client([("GET", CAPS_PATH, {"arcana-host:agent": {}})]) as api:
        with pytest.raises(ArcanaError) as error:
            await api.run_test_profile("a9", "qa.child", "smoke")
        assert error.value.code == "unsupported"
    async with client(
        [
            ("GET", CAPS_PATH, CAPS),
            ("GET", JAIL_PATH, {"arcana-jails:jail": [{**JAIL, "state": "stopped"}]}),
        ]
    ) as api:
        with pytest.raises(ArcanaError) as error:
            await api.run_test_profile("a9", "qa.child", "smoke")
        assert error.value.code == "jail_not_running"


@pytest.mark.asyncio
async def test_job_poll_before_and_after_completion():
    step = {
        "label": "run-test-profile",
        "output": base64.b64encode(b"case: passed\n").decode(),
        "detail": "exited; output-truncated",
        "exit": 0,
        "status": "ok",
        "argv": ["secret"],
        "other": "secret",
    }
    async with client(
        [
            ("GET", JOB_PATH, {"arcana-jobs:job": [{**JOB, "state": "running"}]}),
            ("GET", JOB_PATH, {"arcana-jobs:job": [JOB]}),
            (
                "POST",
                JOB_PATH + "/read",
                {
                    "arcana-jobs:output": {
                        **JOB,
                        "step": [{"label": "other", "output": "boom"}, step],
                    }
                },
            ),
        ]
    ) as api:
        active = await api.get_test_job("a9", JOB_ID, expected_jail="qa.child")
        assert active["state"] == "running" and "result" not in active
        done = await api.get_test_job("a9", JOB_ID, expected_jail="qa.child")
        assert done["ok"] is True
        assert done["result"] == {
            "output": "case: passed\n",
            "truncated": True,
            "runner_status": "exited",
            "outcome": "unknown",
            "exit": 0,
            "status": "ok",
        }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "unexpected", [{"jail": "different"}, {"kind": "service-action"}]
)
async def test_out_of_scope_jobs_do_not_fetch_trace(unexpected):
    async with client(
        [("GET", JOB_PATH, {"arcana-jobs:job": [{**JOB, **unexpected}]})]
    ) as api:
        with pytest.raises(ArcanaError) as error:
            await api.get_test_job("a9", JOB_ID, expected_jail="qa.child")
        assert error.value.code == "not_found"


@pytest.mark.asyncio
async def test_trace_rechecks_identity_and_bounds_output():
    trace = {"state": "done", "kind": "run-test-profile", "jail": "another"}
    async with client(
        [
            ("GET", JOB_PATH, {"arcana-jobs:job": [JOB]}),
            ("POST", JOB_PATH + "/read", {"arcana-jobs:output": trace}),
        ]
    ) as api:
        with pytest.raises(ArcanaError) as error:
            await api.get_test_job("a9", JOB_ID)
        assert error.value.code == "not_found"
    step = {
        "label": "run-test-profile",
        "detail": "exited",
        "output": base64.b64encode(b"x" * (MAX_TEST_OUTPUT + 1)).decode(),
    }
    async with client(
        [
            ("GET", JOB_PATH, {"arcana-jobs:job": [JOB]}),
            (
                "POST",
                JOB_PATH + "/read",
                {"arcana-jobs:output": {**JOB, "step": [step]}},
            ),
        ]
    ) as api:
        result = (await api.get_test_job("a9", JOB_ID))["result"]
        assert result["truncated"] and len(result["output"]) == MAX_TEST_OUTPUT


@pytest.mark.asyncio
async def test_unexpected_ids_paths_and_error_responses():
    async with client([]) as api:
        for host, name in [
            ("FA", "qa"),
            ("a9", "../qa"),
            ("a9", "32"),
            ("a9", ""),
            ("a9", "qa/foo"),
        ]:
            with pytest.raises(ArcanaError, match="Use a "):
                await api.get_jail(host, name)
        for jid in ["1.0", "0", "18446744073709551616"]:
            with pytest.raises(ArcanaError):
                await api.get_test_job("a9", jid)
    async with client(
        [
            (
                "GET",
                FLEET,
                httpx.Response(307, headers={"Location": "https://elsewhere.test"}),
            )
        ]
    ) as api:
        with pytest.raises(ArcanaError) as error:
            await api.list_hosts()
        assert error.value.status == 307
    async with client(
        [("GET", FLEET, httpx.Response(403, text="sensitive reason"))]
    ) as api:
        with pytest.raises(ArcanaError) as error:
            await api.list_hosts()
        assert error.value.code == "forbidden" and "sensitive" not in str(error.value)
    async with client(
        [("GET", FLEET, httpx.Response(200, content=b" " * (MAX_RESPONSE + 1)))]
    ) as api:
        with pytest.raises(ArcanaError) as error:
            await api.list_hosts()
        assert error.value.code == "response_limit"


@pytest.mark.parametrize(
    "origin",
    [
        "http://arcana.test",
        "https://user@arcana.test",
        "https://arcana.test/base?token=yes",
        "https://arcana.test/../other",
    ],
)
def test_rejects_unsafe_base_url(origin):
    with pytest.raises(ValueError):
        ArcanaClient(origin, "sample")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "verdict,exit_code,expected",
    [
        ("passed", 0, "passed"),
        ("skipped: no device", 0, "skipped"),
        ("expected_failure: known issue", 0, "expected_failure"),
        ("failed: assertion", 1, "failed"),
        ("broken: missing case", 1, "runner_error"),
        ("passed", 1, "unknown"),
    ],
)
async def test_kyua_debug_outcomes(verdict, exit_code, expected):
    out = ("a:case  ->  passed\nsmoke_test:smoke  ->  " + verdict + "\n").encode()
    step = {
        "label": "run-test-profile",
        "detail": "exited",
        "exit": exit_code,
        "output": base64.b64encode(out).decode(),
    }
    async with client(
        [
            ("GET", JOB_PATH, {"arcana-jobs:job": [JOB]}),
            (
                "POST",
                JOB_PATH + "/read",
                {"arcana-jobs:output": {**JOB, "step": [step]}},
            ),
        ]
    ) as api:
        result = await api.get_test_job("a9", JOB_ID)
        assert result["outcome"] == expected
        assert result["result"]["outcome"] == expected
        assert result["trace_available"] is True


@pytest.mark.asyncio
async def test_denied_trace_returns_available_job_metadata():
    async with client(
        [
            ("GET", JOB_PATH, {"arcana-jobs:job": [JOB]}),
            ("POST", JOB_PATH + "/read", httpx.Response(403)),
        ]
    ) as api:
        result = await api.get_test_job("a9", JOB_ID)
        assert result["state"] == "done" and result["ok"] is True
        assert result["outcome"] == "unknown" and result["trace_available"] is False
        assert "result" not in result


@pytest.mark.asyncio
async def test_routes_use_named_jail_rib_and_preserve_multipath():
    module = "ietf-ipv6-unicast-routing"
    route = {
        module + ":destination-prefix": "::/0",
        "next-hop": {
            "next-hop-list": {
                "next-hop": [
                    {
                        "outgoing-interface": "vtnet0",
                        module + ":address": "2001:db8::1",
                    },
                    {
                        "outgoing-interface": "vtnet1",
                        module + ":address": "2001:db8:1::1",
                    },
                ]
            }
        },
    }
    path = (
        HOST + "/ietf-logical-network-element:logical-network-elements/"
        "logical-network-element=qa.child/root/ietf-routing:routing/ribs/rib=ipv6-master/routes"
    )
    async with client(
        [
            ("GET", JAIL_PATH, {"arcana-jails:jail": [JAIL]}),
            ("GET", path, {"ietf-routing:routes": {"route": [route, route]}}),
        ]
    ) as api:
        result = await api.get_jail_routes("a9", "qa.child", limit=1)
        assert len(result["routes"]) == 1
        assert result["routes"][0]["destination"] == "::/0"
        assert len(result["routes"][0]["next_hops"]) == 2
        assert result["total"] == 2 and result["truncated"] is True


@pytest.mark.asyncio
async def test_accepted_submission_with_malformed_reply_is_never_retried():
    async with client(
        [
            ("GET", CAPS_PATH, CAPS),
            ("GET", JAIL_PATH, {"arcana-jails:jail": [JAIL]}),
            (
                "POST",
                HOST + "/arcana-jobs:submit",
                httpx.Response(200, text="not json"),
            ),
        ]
    ) as api:
        with pytest.raises(ArcanaError) as error:
            await api.run_test_profile("a9", "qa.child", "smoke")
        assert error.value.code == "submission_unknown"


@pytest.mark.asyncio
async def test_list_test_jobs_filters_then_sorts_and_limits():
    queue = {
        "job": [
            {**JOB, "id": "1", "created": "8", "title": "sensitive"},
            {**JOB, "id": "9", "created": "21"},
            {**JOB, "id": "10", "created": "21", "peer": "private"},
            {**JOB, "jail": "other", "id": "100", "created": "99"},
            {**JOB, "kind": "service-action", "id": "101", "created": "99"},
            {**JOB, "id": "7"},
        ]
    }
    async with client(
        [("GET", HOST + "/arcana-jobs:jobs", {"arcana-jobs:jobs": queue})]
    ) as api:
        result = await api.list_test_jobs("a9", "qa.child", limit=2)
        assert result["jail_name"] == "qa.child" and result["total"] == 4
        assert result["truncated"] is True
        assert [j["job_id"] for j in result["jobs"]] == ["10", "9"]
        assert all(
            set(j) == {"job_id", "kind", "state", "ok", "created"}
            for j in result["jobs"]
        )


@pytest.mark.asyncio
async def test_list_test_jobs_distinguishes_an_empty_queue_from_a_bad_job_id():
    path = HOST + "/arcana-jobs:jobs"
    async with client(
        [
            (
                "GET",
                path,
                {"arcana-jobs:jobs": {"job": [{**JOB, "jail": "different"}]}},
            ),
            ("GET", path, {"arcana-jobs:jobs": {"job": [{**JOB, "id": None}]}}),
        ]
    ) as api:
        assert await api.list_test_jobs("a9", "qa.child") == {
            "host_id": "a9",
            "jail_name": "qa.child",
            "jobs": [],
            "total": 0,
            "truncated": False,
        }
        with pytest.raises(ArcanaError) as error:
            await api.list_test_jobs("a9", "qa.child")
        assert error.value.code == "invalid_response"
        with pytest.raises(ArcanaError) as error:
            await api.list_test_jobs("a9", "qa.child", limit=True)
        assert error.value.code == "invalid_argument"

@pytest.mark.asyncio
@pytest.mark.parametrize("policy", [{}, {"developer-mode": False}])
async def test_profile_policy_fails_closed_before_submission(policy):
    agent = {"feature": ["run-test-profile"], **policy}
    async with client([("GET", CAPS_PATH, {"arcana-host:agent": agent})]) as api:
        with pytest.raises(ArcanaError) as caught:
            await api.run_test_profile("a9", "qa.child", "smoke")
        assert caught.value.code == "developer_mode_disabled"


@pytest.mark.asyncio
async def test_host_network_and_special_route():
    iface = {
        "name": "gre0",
        "ietf-network-instance:bind-ni-name": "blue",
        "arcana-interfaces:tunnel-fib": 0,
        "arcana-interfaces:tunnel": {"local": "192.0.2.1", "extra": "omit"},
    }
    route = {
        "ietf-ipv4-unicast-routing:destination-prefix": "192.0.2.0/24",
        "next-hop": {"special-next-hop": "blackhole"},
    }
    async with client([
        ("GET", HOST + "/ietf-interfaces:interfaces",
         {"ietf-interfaces:interfaces": {"interface": [iface]}}),
        ("GET", HOST + "/ietf-routing:routing/ribs/rib=ipv4-master/routes",
         {"ietf-routing:routes": {"route": [route]}}),
    ]) as api:
        result = await api.get_host_network("a9")
        row = result["interfaces"][0]
        assert row["network_instance"] == "blue"
        assert row["tunnel_fib"] == 0
        assert row["tunnel"] == {"local": "192.0.2.1"}
        result = await api.get_routes("a9", family="ipv4")
        assert result["routes"][0]["next_hops"] == [{"special-next-hop": "blackhole"}]


@pytest.mark.asyncio
@pytest.mark.parametrize("jail_name", [None, "qa.child"])
async def test_named_fib_uses_selected_mount(jail_name):
    root = HOST
    requests = []
    if jail_name:
        requests.append(("GET", JAIL_PATH, {"arcana-jails:jail": [JAIL]}))
        root += ("/ietf-logical-network-element:logical-network-elements/"
                 "logical-network-element=qa.child/root")
    instances = root + "/ietf-network-instance:network-instances"
    table = {"network-instance": [{"name": "blue wan", "arcana-network-instance:fib": 2}]}
    path = instances + "/network-instance=blue wan/vrf-root/ietf-routing:routing/ribs/rib=ipv6-master/routes"
    requests.extend([
        ("GET", instances, {"ietf-network-instance:network-instances": table}),
        ("GET", path, {"ietf-routing:routes": {}}),
    ])
    async with client(requests) as api:
        result = await api.get_routes("a9", jail_name, fib=2)
        assert result["network_instance"] == "blue wan"
        assert result["fib"] == 2
        assert result.get("jail_name") == jail_name


@pytest.mark.asyncio
async def test_unavailable_fib_never_falls_back():
    jail = ("GET", JAIL_PATH, {"arcana-jails:jail": [JAIL]})
    path = (HOST + "/ietf-logical-network-element:logical-network-elements/"
            "logical-network-element=qa.child/root/ietf-network-instance:network-instances")
    async with client([jail, ("GET", path, {"ietf-network-instance:network-instances": {}})]) as api:
        with pytest.raises(ArcanaError) as exc:
            await api.get_routes("a9", "qa.child", fib=2)
        assert exc.value.code == "unavailable"
    shared = {"arcana-jails:jail": [{**JAIL, "vnet": False}]}
    async with client([("GET", JAIL_PATH, shared)]) as api:
        with pytest.raises(ArcanaError) as exc:
            await api.get_routes("a9", "qa.child", fib=2)
        assert exc.value.code == "unavailable"


@pytest.mark.asyncio
async def test_monitor_scope_and_sample_order():
    def monitors(request):
        assert json.loads(request.content) == {"arcana-probe:input": {"monitors": True}}
        history = [{"time": str(i), "delay": "1.2", "extra": True} for i in range(3)]
        rows = [
            {"id": "edge", "local-only": True},
            {"id": "edge", "jail": "qa.child", "local-only": False, "sample": history},
            {"id": "legacy", "jail": "qa.child"},
        ]
        return httpx.Response(200, json={"arcana-probe:output": {"target": rows}})

    read = ("POST", HOST + "/arcana-probe:probes/read", monitors)
    async with client([read, read, read]) as api:
        host = await api.list_monitors("a9")
        assert host["total"] == 1 and host["monitors"][0]["scope"] == "local"
        result = await api.list_monitors("a9", "qa.child", samples=2)
        edge, legacy = result["monitors"]
        assert edge["scope"] == "remote" and legacy["scope"] == "unknown"
        assert edge["samples_truncated"]
        assert edge["samples"] == [{"time": t, "delay": "1.2"} for t in ("1", "2")]
        result = await api.list_monitors("a9", "qa.child", limit=1, samples=0)
        assert result["truncated"] and result["monitors"][0]["samples"] == []


@pytest.mark.asyncio
async def test_jobs_scope_deadline_and_projection():
    pending = {
        "id": JOB_ID, "kind": "geneve", "state": "unconfirmed", "confirm-by": "1900000000",
        "jail": "qa.child", "steps-done": 1, "steps-total": 2,
    }

    def jobs(request):
        assert "title" not in request.url.params["fields"]
        assert "confirm-by" in request.url.params["fields"]
        rows = [
            JOB,
            {"kind": "route", "state": "running", "id": "2"},
            {**pending, "id": "3", "jail": "other"},
            {**pending, "id": "4", "state": "done"},
            {**pending, "user": "private", "title": "omit", "error": "omit"},
        ]
        return httpx.Response(200, json={"arcana-jobs:jobs": {"job": rows}})

    read = ("GET", HOST + "/arcana-jobs:jobs", jobs)
    async with client([read] * 4) as api:
        assert (await api.list_jobs("a9"))["total"] == 1
        assert (await api.list_jobs("a9", "qa.child"))["total"] == 2
        result = await api.list_jobs("a9", "qa.child", state="unconfirmed")
        assert result["jobs"] == [{
            "job_id": JOB_ID, "kind": "geneve", "state": "unconfirmed",
            "confirm-by": "1900000000", "steps-done": 1, "steps-total": 2,
        }]
        assert (await api.list_jobs("a9", "qa.child", job_id="3"))["jobs"] == []


@pytest.mark.asyncio
async def test_invalid_monitor_scope_and_job_deadline():
    output = {"target": [{"id": "edge", "local-only": "false"}]}
    queue = {"job": [{"id": "1", "kind": "route", "state": "unconfirmed", "confirm-by": True}]}
    async with client([
        ("POST", HOST + "/arcana-probe:probes/read", {"arcana-probe:output": output}),
        ("GET", HOST + "/arcana-jobs:jobs", {"arcana-jobs:jobs": queue}),
    ]) as api:
        with pytest.raises(ArcanaError, match="unexpected"):
            await api.list_monitors("a9")
        with pytest.raises(ArcanaError, match="unexpected"):
            await api.list_jobs("a9")


@pytest.mark.asyncio
async def test_kyua_report_selection():
    features = ["run-test-profile", "kyua-suite", "kyua-selection"]
    caps = {"arcana-host:agent": {"feature": features, "developer-mode": True}}

    def submit(request):
        changes = json.loads(request.content)["arcana-jobs:input"]["change"]
        assert changes == [{"run-test-profile": {
            "jail": "qa.child", "profile": "net", "verb": "report",
            "selection": "sys/net/if_test:basic", "args": ["parallelism=3"],
        }}]
        return httpx.Response(200, json={"arcana-jobs:output": {"id": [JOB_ID]}})

    async with client([
        ("GET", CAPS_PATH, caps),
        ("GET", JAIL_PATH, {"arcana-jails:jail": [JAIL]}),
        ("POST", HOST + "/arcana-jobs:submit", submit),
    ]) as api:
        result = await api.run_test_profile(
            "a9", "qa.child", "net", operation="report",
            selection="sys/net/if_test:basic", parallelism=3,
        )
        assert result["operation"] == "report" and result["job_id"] == JOB_ID


@pytest.mark.asyncio
@pytest.mark.parametrize("options", [
    {"selection": "../case:x"}, {"selection": "sys/net"}, {"selection": "a:-x"},
    {"operation": "config", "selection": "a"}, {"parallelism": 33},
    {"parallelism": True}, {"operation": "exec"},
])
async def test_invalid_kyua_options(options):
    async with client([]) as api:
        with pytest.raises(ArcanaError) as error:
            await api.run_test_profile("a9", "qa.child", "net", **options)
        assert error.value.code == "invalid_argument"


@pytest.mark.asyncio
@pytest.mark.parametrize("options", [{"operation": "list"}, {"selection": "a:x"}])
async def test_legacy_agent_refuses_new_kyua_options(options):
    async with client([("GET", CAPS_PATH, CAPS)]) as api:
        with pytest.raises(ArcanaError) as error:
            await api.run_test_profile("a9", "qa.child", "net", **options)
        assert error.value.code == "unsupported"


@pytest.mark.asyncio
async def test_active_route_and_page():
    module = "ietf-ipv4-unicast-routing"
    def lookup(request):
        assert json.loads(request.content) == {
            "ietf-routing:input": {module + ":destination-address": "192.0.2.9"}
        }
        route = {module + ":destination-prefix": "192.0.2.0/24"}
        return httpx.Response(200, json={"ietf-routing:output": {"route": route}})

    def page(request):
        assert json.loads(request.content)["arcana-network:input"] == {
            "family": "inet", "jail": "qa.child", "fib": 2, "offset": 5
        }
        table = {"address-family": "Internet", "rt-entry": [{"destination": "default"}] * 2}
        return httpx.Response(200, json={"arcana-network:output": {"rt-family": [table]}})

    async with client([
        ("POST", HOST + "/ietf-routing:routing/ribs/rib=ipv4-master/active-route", lookup),
        ("GET", JAIL_PATH, {"arcana-jails:jail": [JAIL]}),
        ("POST", HOST + "/arcana-network:network/routes", page),
    ]) as api:
        match = await api.get_routes("a9", destination="192.0.2.9")
        assert match["routes"][0]["destination"] == "192.0.2.0/24"
        result = await api.get_routes("a9", "qa.child", family="ipv4", fib=2, offset=5, limit=1)
        assert result["next_offset"] == 6 and result["truncated"]


async def test_stats_filters_and_excludes_unrequested_fields():
    def stats(request):
        assert "stats(cpu;load1;" in request.url.params["fields"]
        return httpx.Response(200, json={"arcana-host:host": {
            "release": "15.0", "stats": {"memory-used": "1234", "extra": "private"},
            "agent": {"extra": "private"},
        }})
    async with client([("GET", HOST + "/arcana-host:host", stats)]) as api:
        assert await api.get_host_stats("a9") == {
            "host_id": "a9", "host": {"release": "15.0"}, "stats": {"memory-used": "1234"},
        }


@pytest.mark.parametrize("kind", ["service", "package"])
@pytest.mark.parametrize("jail", [None, "qa.child"])
async def test_inventory_is_scoped_and_paginated(kind, jail):
    module = "arcana-" + kind + "s"
    path = (JAIL_PATH if jail else HOST) + f"/{module}:{kind}s"
    def reply(request):
        if jail:
            assert not request.content
            assert not request.url.query
        else:
            assert request.url.params["fields"].startswith(kind + "(name;")
            assert "variable" not in request.url.params["fields"]
        key = module + (":output" if jail else f":{kind}s")
        return httpx.Response(200, json={key: {kind: [
            {"name": "pkg2"}, {"name": "other"},
            {"name": "pkg1", "variable": [{"value": "private"}]},
        ]}})
    req = ("POST", path + "/read", reply) if jail else ("GET", path, reply)
    async with client([req, req]) as api:
        page = await api.inventory("a9", kind, jail, "PKG", 0, 1)
        assert page["items"] == [{"name": "pkg1"}]
        assert page["total"] == 2
        page = await api.inventory("a9", kind, jail, "PKG", page["next_offset"], 1)
        assert page["items"] == [{"name": "pkg2"}]
        assert page["next_offset"] is None


@pytest.mark.parametrize("kind", ["pool", "disk", "dataset", "snapshot", "mount"])
async def test_storage_projection(kind):
    key = "on" if kind == "mount" else "name"
    body = {"arcana-storage:storage": {kind: [{key: "disk", "keylocation": "private"}]}}
    async with client([("GET", HOST + "/arcana-storage:storage", body)]) as api:
        assert (await api.inventory("a9", kind))["items"] == [{key: "disk"}]
        with pytest.raises(ArcanaError):
            await api.inventory("a9", kind, "qa.child")


async def test_inventory_refuses_bad_input_and_nested_values():
    body = {"arcana-services:services": {"service": [{"name": "svc", "pid": {"extra": 1}}]}}
    async with client([("GET", HOST + "/arcana-services:services", body)]) as api:
        for opts in ({"jail_name": "../x"}, {"limit": 257}, {"offset": -1}, {}):
            with pytest.raises(ArcanaError):
                await api.inventory("a9", "service", **opts)


async def test_resolver_fallback_fits_connection_budget():
    def check(request):
        # A jail's resolver may spend two five-second intervals on fallback.
        assert 10 < request.extensions["timeout"]["connect"] < 30
        assert request.extensions["timeout"]["pool"] == 5
        return httpx.Response(200, json={"arcana-fleet:fleet": {"host": []}})

    async with ArcanaClient("https://console.invalid", "fixture",
                            transport=httpx.MockTransport(check)) as client:
        await client.list_hosts()
