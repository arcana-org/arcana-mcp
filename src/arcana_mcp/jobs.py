"""Native Arcana job requests scoped to a host or one named jail."""

import re
from typing import Any

from mcp.server.fastmcp.exceptions import ToolError
from pydantic import StrictInt

from . import console
from .catalog import JOB_FIELDS, JOB_KINDS
from .client import (
    ArcanaError,
    JOB_FIELDS as STATUS_FIELDS,
    JOB_STATES,
    PROGRESS_FIELDS,
    TEST_FEATURE,
    _host,
    _invalid,
    _jail,
    _job_id,
    _malformed,
    _object,
    _rows,
    _select,
)

INPUT = "arcana-jobs:input"
OUTPUT = "arcana-jobs:output"
FIELDS = {field["field"].replace("_", "-"): field for field in JOB_FIELDS}
KINDS = {kind["kind"]: kind for kind in JOB_KINDS}
BATCH_LIMIT = 256  # The agent's maximum number of outstanding jobs.
STEP_LIMIT = 100
SAFE_TIMEOUT = (10, 3600)  # Console's SAFE_WAIT_MIN/MAX.
STEP_KINDS = {"daemon", "lib", "syscall", "file", "exec"}
STEP_STATES = {"ok", "failed", "incomplete"}

# These job arguments describe resources and options. The generic adapter
# accepts only reviewed argument shapes, with the agent still validating
# the operation and authorizing it. Keep file contents and shell configuration
# out of this interface.
POUDRIERE_ARGS = {
    "bulk": "jail ports set jobs origin",
    "image": "jail name size",
    "jail-create": "name version arch method kernel build pkgbase-set",
    "jail-delete": "name",
    "jail-update": "name version kernel build",
    "options": "jail ports set origin on off",
    "ports-create": "name method branch url path",
    "ports-delete": "name",
    "ports-update": "name",
    "repo-edit": "name jail ports set origin preview",
    "repo-remove": "name jail ports set preview",
    "stop": "run",
}
SCALAR_ARGS = {
    "bird", "boot-environment", "bridge", "cam", "geneve", "gpart", "jail-allow",
    "crash", "jail-conf", "kmod", "monitor", "mount", "netgraph", "ntp", "process",
    "rtadvd", "smtpd", "zfs", "zpool",
}
NAMED_ARGS = {
    "carp": {"*": "vhid advbase advskew version prio interval state"},
    "clamav": {"mirrors": "mirror"},
    "hast": {"create": "resource", "enable": "enable", "role": "resource role"},
    "iscsi": {"enable": "enable"},
    "nfs": {"server": "enable minor threads pnfs mirror", "share": "dataset sharenfs"},
    "speeder": {
        "*": "profile", "enable": "", "disable": "",
        "conf": "profile role listen remote mode mtu fec timeout report fifo svcj svcj_ipaddrs",
    },
    "suricata": {
        "rule": "on off drop default", "source-enable": "name", "source-disable": "name",
        "source-remove": "name", "source-add": "name url", "pcap": "instance file",
    },
    "sysfile": {"rc": "kern_securelevel_enable kern_securelevel"},
}
WITHHELD_VERBS = {
    "cert": {"add"},
    "geom": {"eli"},
    "hast": {"conf"},
    "iscsi": {"conf"},
    "jail-conf": {"defaults", "edit", "make", "template"},
    "nfs": {"exports"},
    "poudriere": {"conf", "make-conf"},
    "smtpd": {"conf", "conf-text", "entry", "table"},
    "ssh": {"authorize", "banner", "options", "sign", "unauthorize", "user-cas"},
    "sslproxy": {"conf"},
    "sysfile": set(KINDS["sysfile"]["values"]["verb"]) - {"rc", "periodic"},
    "zfs": {"change-key", "load-key", "unload-key"},
}
HOST_ONLY_VERBS = {
    "crash": {"dump-delete"},
    "nfs": {"share"},
    "poudriere": {"image"},
    "suricata": {"pcap"},
    "sysfile": {"rc"},
}
VARIABLE_RESTRICTED = re.compile(
    r"(?:^|_)(?:auth|key|pass|psk|cert|hash|salt|shell|cmd|command|exec|script|"
    r"hook|precmd|postcmd|startcmd|stopcmd|restartcmd|env|program)(?:_|$)", re.I
)
WITHHELD_FIELDS = frozenset({"text", "profile", "selection"})
WITHHELD_KINDS = frozenset({TEST_FEATURE, "cron"})
SUMMARY_FIELDS = (
    "action", "address", "child", "conn", "dataset", "destination", "gateway",
    "interface", "release", "service", "snapshot", "verb",
)
IMAGE_JOB = ("poudriere", "image")


def job_policy(kind):
    """Report which native fields and verbs the typed adapter accepts."""
    spec = KINDS.get(kind)
    supported = spec is not None and kind not in WITHHELD_KINDS
    fields = set()
    if spec:
        fields = {field.replace("_", "-") for field in (*spec["needs"], *spec["uses"])}
        fields.discard("safe")
    withheld_fields = {field for field in fields if field in WITHHELD_FIELDS or _private(field)}
    if not supported:
        withheld_fields = fields
    withheld_verbs = WITHHELD_VERBS.get(kind, set())
    policy = {
        "native_supported": supported,
        "native_fields": sorted(fields - withheld_fields),
        "withheld_fields": sorted(withheld_fields),
        "withheld_verbs": sorted(withheld_verbs),
    }
    verbs = set(spec["values"].get("verb", [])) if spec else set()
    if verbs:
        policy["supported_verbs"] = sorted(verbs - withheld_verbs) if supported else []
    if "args" in fields - withheld_fields:
        policy["argument_constraints"] = "Native declarative values only; shell and secrets are withheld."
        if kind in NAMED_ARGS or kind == "poudriere":
            named = NAMED_ARGS.get(kind, POUDRIERE_ARGS)
            policy["named_arguments"] = {verb: keys.split() for verb, keys in named.items()}
    if kind == "bhyve":
        policy["safe_unavailable"] = ["*"]
    elif kind == "poudriere":
        policy["safe_unavailable"] = ["image"]
    if kind in HOST_ONLY_VERBS:
        policy["host_only_verbs"] = sorted(HOST_ONLY_VERBS[kind])
    return policy


def _scope(host_id, jail_name):
    root = _host(host_id)
    if jail_name is not None:
        _jail(jail_name)
    return root


def _target(host_id, jail_name, job_id=None):
    target = f"host={host_id}"
    if jail_name is not None:
        target += f"/jail={jail_name}"
    if job_id is not None:
        target += f"/job={job_id}"
    return target


def _confirm(action, host_id, jail_name, confirm, job_id=None):
    expected = f"{action} {_target(host_id, jail_name, job_id)}"
    if confirm != expected:
        raise _invalid(f"Confirm the exact target with '{expected}'.")


def _job_path(root, job_id):
    if not _job_id(job_id):
        raise _invalid("Use a canonical decimal Arcana job ID.")
    return f"{root}/arcana-jobs:jobs/job={job_id}"


def _private(value):
    return bool(console.PRIVATE.search(value) or console.sensitive(value))


def _text(value):
    # In particular, reject shell syntax and embedded URL credentials.
    return (isinstance(value, str) and len(value) <= 2048
            and (not value or value.isprintable())
            and not re.search(r"[;&|$<>\\\x60]|://[^/\s]*@", value)
            and not _private(value))


def _bounded_number(value, pattern, low, high):
    return re.fullmatch(pattern, value) is not None and low <= int(value) <= high


def _argument_list(kind, verb, values):
    if kind == "ipfw":
        tokens = r"[A-Za-z0-9._:/,{}!()=+*@<>%~^&|#\[\]-]{1,255}"
        alias = r"\$[A-Za-z_][A-Za-z0-9_]{0,31}"
        if any(_private(word) or not re.fullmatch(f"(?:{tokens}|{alias})", word)
               or word.startswith("-") for word in values):
            raise _invalid("Use native ipfw rule or object tokens.")
        return
    if kind == "sysctl":
        if (len(values) != 2 or not re.fullmatch(r"[A-Za-z0-9_.%-]{1,200}", values[0])
                or not re.fullmatch(r"[A-Za-z0-9_.:/%+@=, -]*", values[1])):
            raise _invalid("Supply a native sysctl name and value.")
        return
    if kind in SCALAR_ARGS:
        if kind == "zfs" and any(
            re.match(r"key(location|format|source)(=|$)", word, re.I) for word in values
        ):
            raise ArcanaError("restricted", "Generic jobs withhold dataset key operations.")
        if not all(re.fullmatch(r"[A-Za-z0-9_.:/%+@=,-]+", value)
                   and not value.startswith("-") for value in values):
            raise _invalid("Use declarative native job arguments.")
        return
    if kind == "geom":
        if (not 1 <= len(values) <= 32 or any(
            not re.fullmatch(r"[A-Za-z0-9._/:=,+-]{1,128}", word)
            or ".." in word or word.startswith("=") for word in values
        )):
            raise _invalid("Use native GEOM words and flags.")
        return
    if kind == "ssh":
        if not all(re.fullmatch(r"[A-Za-z0-9._@*?!%:/-]+", word) for word in values):
            raise _invalid("Use native SSH settings and values.")
        return
    if kind == "sysfile" and verb == "periodic":
        if not values or not all(re.fullmatch(r"[a-z0-9_]{1,57}_enable=(?:YES|NO)", word)
                                 and _variable(word.partition("=")[0]) for word in values):
            raise _invalid("Use native periodic setting names with YES or NO values.")
        return
    if kind == "bhyve":
        allowed = ("name image cpus memory" if verb == "create" else "name").split()
    elif kind == "poudriere":
        allowed = POUDRIERE_ARGS.get(verb, "").split()
    elif kind in NAMED_ARGS:
        named = NAMED_ARGS[kind]
        allowed = named.get(verb, named.get("*", "")).split()
    elif not values:
        return
    else:
        allowed = []
    repeatable = {"poudriere": {"origin", "on", "off"}, "clamav": {"mirror"}}
    args = {}
    ratios = 0
    for word in values:
        name, sep, value = word.partition("=")
        if (kind, verb) == ("speeder", "fec") and re.fullmatch(r"[0-9]+:[0-9]+(?:,[0-9]+:[0-9]+)*", word):
            ratios += 1
            continue
        pattern = (r"[A-Za-z0-9_.:/%+@=, -]+" if (kind, name) == ("nfs", "sharenfs")
                   else r"[A-Za-z0-9_.:/%+@=,~\[\]-]*")
        if (not sep or name not in allowed
                or name in args and name not in repeatable.get(kind, ())
                or not re.fullmatch(pattern, value)):
            raise _invalid("Use the native declarative arguments for this verb.")
        args[name] = value
    if (kind, verb) == ("speeder", "fec") and ratios != 1:
        raise _invalid("Supply one native UDPspeeder ratio list.")
    if kind != "bhyve" and (kind, verb) != IMAGE_JOB:
        return
    if args.keys() != set(allowed):
        raise _invalid("Supply all the named native arguments for this verb.")
    name_length = 31 if (kind, verb) == IMAGE_JOB else 32
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", args["name"]) or len(args["name"]) > name_length:
        raise _invalid("Use a valid native image or virtual machine name.")
    if (kind, verb) == IMAGE_JOB:
        if (not re.fullmatch(r"(?!-)[A-Za-z0-9_:+-]{1,64}", args["jail"])
                or not _bounded_number(args["size"], r"[1-9][0-9]?", 1, 16)):
            raise _invalid("Supply a Poudriere build jail and image size of 1 to 16 GiB.")
    elif verb == "create" and (
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,31}", args["image"])
        or not _bounded_number(args["cpus"], r"[0-9]{1,4}", 1, 4)
        or not _bounded_number(args["memory"], r"[0-9]{1,4}", 256, 4096)
    ):
        raise _invalid("Use a valid bhyve image name, 1 to 4 CPUs and 256 to 4096 MiB.")


def _variable(name):
    return (isinstance(name, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", name)
            and not _private(name) and VARIABLE_RESTRICTED.search(name) is None)


def _service_settings(params):
    settings, unset = params.get("set", []), params.get("unset", [])
    if (not isinstance(settings, list) or not isinstance(unset, list)
            or len(settings) + len(unset) > 256):
        raise _invalid("Use a list of native service variable records and a list of names.")
    names = []
    for setting in settings:
        if (not isinstance(setting, dict) or setting.keys() != {"name", "value"}
                or not _variable(setting["name"]) or not _text(setting["value"])
                or not re.fullmatch(r"[A-Za-z0-9 ._:/,%+=@~\[\]-]*", setting["value"])):
            raise _invalid("Use a safe nonsecret service variable name and literal value.")
        names.append(setting["name"])
    if not all(map(_variable, unset)):
        raise _invalid("Use safe nonsecret service variable names.")
    names.extend(unset)
    if len(names) != len(set(names)):
        raise _invalid("Use each service variable only once.")


def _field(kind, name, value, params, options):
    spec = FIELDS[name]
    field_type = spec["type"]
    words = options.get(spec["field"])
    if words is not None:
        valid = isinstance(value, str) and value in words
    elif field_type == "text":
        valid = _text(value)
    elif field_type == "bool":
        valid = type(value) is bool
    elif field_type == "number":
        low, high = spec.get("range", (0, 2**32 - 1))
        valid = type(value) is int and low <= value <= high
    elif field_type == "list":
        valid = isinstance(value, list) and len(value) <= 256 and (
            all(isinstance(word, str) for word in value)
            if kind == "ipfw" and name == "args" else all(map(_text, value))
        )
    else:
        valid = False
    if not valid:
        raise _invalid("Use the field types and values in the native Arcana job schema.")
    if name == "args":
        _argument_list(kind, params.get("verb"), value)


def _safe_wait(value):
    if type(value) is not int or not SAFE_TIMEOUT[0] <= value <= SAFE_TIMEOUT[1]:
        raise _invalid("Use a safe timeout between 10 and 3600 seconds.")
    return value


def _changes(changes, jail_name, safe_timeout):
    if not isinstance(changes, list) or not 1 <= len(changes) <= BATCH_LIMIT:
        raise _invalid("Supply between 1 and 256 native changes in order.")
    if safe_timeout is not None:
        _safe_wait(safe_timeout)
    batch = []
    for change in changes:
        if not isinstance(change, dict):
            raise _invalid("Each change must be a native job object.")
        kinds = change.keys() - {"safe", "safe-wait"}
        if len(kinds) != 1:
            raise _invalid("Choose one native job kind per change.")
        kind = next(iter(kinds))
        spec = KINDS.get(kind)
        params = change[kind]
        if spec is None or kind in WITHHELD_KINDS or not isinstance(params, dict):
            raise _invalid("Choose a supported native job kind and options.")
        # The YAML names are the YANG field names with underscores replaced
        # by hyphens. The safe flag lives outside the kind's container.
        needs = {field.replace("_", "-") for field in spec["needs"]}
        uses = needs | {field.replace("_", "-") for field in spec["uses"]}
        uses.discard("safe")
        params = dict(params)
        verb = params.get("verb")
        if (kind == "bhyve" or (kind, verb) == IMAGE_JOB) and "args" not in params:
            raise _invalid("Supply the named native arguments for this job.")
        if jail_name is not None:
            if ("jail" not in uses or spec.get("host")
                    or isinstance(verb, str) and verb in HOST_ONLY_VERBS.get(kind, ())):
                raise _invalid("This kind of change belongs to the host.")
            if params.get("jail", jail_name) != jail_name:
                raise _invalid("Each change must use the selected jail.")
            params["jail"] = jail_name
        elif "jail" in params:
            raise _invalid("Use jail_name to select one named jail for the batch.")
        # The generated YANG has no min-elements on leaf-lists. The agent
        # decides whether a particular verb accepts an empty list.
        mandatory = {field for field in needs if FIELDS[field]["type"] not in {"list", "map"}}
        if not mandatory <= params.keys() <= uses:
            raise _invalid("Supply only the fields declared for the native job kind.")
        if any(key in WITHHELD_FIELDS or _private(key) for key in params):
            raise ArcanaError("restricted", "Private and free-form job fields are withheld.")
        # Validate verbs before applying any verb-specific argument rules.
        options = spec["values"]
        if "verb" in params:
            _field(kind, "verb", verb, params, options)
            if verb in WITHHELD_VERBS.get(kind, ()):
                raise ArcanaError("restricted", "This verb requires an unavailable native job option.")
        checked = {"verb"}
        if kind == "service-config":
            _service_settings(params)
            checked.update(("set", "unset"))
        for name, value in params.items():
            if name not in checked:
                _field(kind, name, value, params, options)
        item = {kind: params}
        safe = change.get("safe", safe_timeout is not None)
        if type(safe) is not bool or safe_timeout is not None and not safe:
            raise _invalid("A safe timeout requires safe mode for every change.")
        if safe and (kind == "bhyve" or (kind, verb) == IMAGE_JOB):
            raise _invalid("Native bhyve and Poudriere image jobs require ordinary mode.")
        if "safe" in change or safe:
            item["safe"] = safe
        wait = _safe_wait(change["safe-wait"]) if "safe-wait" in change else safe_timeout
        if wait is not None:
            if not safe or safe_timeout is not None and safe_timeout != wait:
                raise _invalid("Use one safe timeout for these changes.")
            item["safe-wait"] = wait
        batch.append(item)
    return batch


async def _request(client, method, path, **options):
    return await console.request(client, (f"{method} {path}",), method, path, **options)


def _unknown():
    return ArcanaError("outcome_unknown", "Check Arcana job state before submitting again.")


async def _mutate(client, path, inputs, **options):
    try:
        return await _request(client, "POST", path, body={INPUT: inputs}, **options)
    except ArcanaError as error:
        if error.code in {"invalid_response", "response_limit"} or (
            error.code == "restricted" and error.message == "Sensitive response withheld."
        ):
            raise _unknown() from None
        raise


def _output(response):
    return _object(_object(response.get("data")).get(OUTPUT))


def _not_found():
    return ArcanaError("not_found", "No generic job matches the selected scope.")


async def inspect(client, host_id, job_id, *, jail_name=None, include_trace=False):
    root = _scope(host_id, jail_name)
    path = _job_path(root, job_id)
    fields = STATUS_FIELDS + PROGRESS_FIELDS
    try:
        response = await _request(client, "GET", path, query={"fields": ";".join(fields)})
    except ArcanaError as error:
        if error.status == 404:
            raise _not_found() from None
        raise
    rows = _rows(_object(response.get("data")).get("arcana-jobs:job"))
    if len(rows) != 1 or rows[0].get("id") != job_id:
        raise _malformed()
    row = rows[0]
    kind = row.get("kind")
    if kind == TEST_FEATURE or row.get("jail") != jail_name:
        raise _not_found()
    if (not isinstance(kind, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", kind)
            or _private(kind) or row.get("state") not in JOB_STATES):
        raise _malformed()
    for field in ("created", "started", "finished", "confirm-by"):
        if field in row and (type(row[field]) not in (str, int)
                             or not re.fullmatch(r"-?[0-9]{1,19}", str(row[field]))
                             or not -(2**63) <= int(row[field]) < 2**63):
            raise _malformed()
    if "ok" in row and type(row["ok"]) is not bool:
        raise _malformed()
    for field in ("steps-done", "steps-total"):
        if field in row and (type(row[field]) is not int or not 0 <= row[field] < 2**32):
            raise _malformed()
    result = {"host_id": host_id, "jail_name": jail_name, "job_id": job_id,
              **_select(row, tuple(field for field in fields if field not in {"jail", "id"}))}
    if include_trace:
        result.update(await _trace(client, path, kind, jail_name))
    return result


def _step(row):
    step = _select(row, ("id", "parent", "kind", "status", "exit"))
    for name, low, high in (("id", 0, 2**32 - 1), ("parent", -1, 2**31 - 1),
                            ("exit", -2**31, 2**31 - 1)):
        if (name == "id" or name in step) and (
            type(step.get(name)) is not int or not low <= step[name] <= high
        ):
            raise _malformed()
    for name, options in (("kind", STEP_KINDS), ("status", STEP_STATES)):
        if name in step and (not isinstance(step[name], str) or step[name] not in options):
            raise _malformed()
    label = row.get("label")
    if (isinstance(label, str) and re.fullmatch(r"[A-Za-z0-9_./:+-]{1,128}", label)
            and not _private(label)):
        step["label"] = label
    return step


def _steps(out):
    rows = _rows(out.get("step", []))
    return {"steps": [_step(row) for row in rows[:STEP_LIMIT]],
            "steps_truncated": len(rows) > STEP_LIMIT,
            "failed_steps": sum(row.get("status") == "failed" for row in rows)}


async def _trace(client, path, kind, jail_name):
    unavailable = {"trace_available": False}
    try:
        response = await _request(client, "POST", path + "/read")
    except ArcanaError as error:
        if (error.status in {403, 404, 405, 501}
                or error.code in {"restricted", "response_limit", "outcome_unknown"}):
            return unavailable
        raise
    if response["status"] == 204:
        return unavailable
    out = _output(response)
    if out.get("jail") != jail_name or out.get("kind") != kind:
        return unavailable
    if out.get("state") not in JOB_STATES:
        raise _malformed()
    steps = _steps(out)
    return {"trace_available": bool(steps["steps"]), "trace_state": out["state"], **steps}


def _summary(change):
    kind = next(key for key in change if key not in {"safe", "safe-wait"})
    params = change[kind]
    summary = _select(params, SUMMARY_FIELDS)
    args = params.get("args", [])
    if args and kind in {"ipfw", "sysctl", "zfs", "zpool"} and re.fullmatch(
        r"[A-Za-z0-9_.:/%+@-]{1,128}", args[0]
    ):
        summary["target"] = args[0]
    return {kind: summary, **_select(change, ("safe", "safe-wait"))}


def _notes(out):
    notes = []
    failures = 0
    values = out.get("note", [])
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        raise _malformed()
    for index, value in enumerate(values):
        failure = ": would fail:" in value or ": the undo would fail:" in value
        failures += failure
        if index >= STEP_LIMIT:
            continue
        timer = re.search(r": a safe change: kept when it is confirmed within ([0-9]{1,4}) s, else undone$", value)
        if timer:
            notes.append({"kind": "safe", "safe_timeout": int(timer[1])})
        elif failure:
            notes.append({"kind": "would_fail"})
        else:
            notes.append({"kind": "agent_note"})
    return {"notes": notes, "notes_truncated": len(values) > STEP_LIMIT,
            "failure_notes": failures}


async def preview(client, host_id, changes=None, *, jail_name=None, job_id=None,
                  safe_timeout=None):
    root = _scope(host_id, jail_name)
    result = {"host_id": host_id, "jail_name": jail_name}
    if job_id is not None:
        if changes is not None or safe_timeout is not None:
            raise _invalid("Preview either a native batch or an unconfirmed job's undo.")
        job = await inspect(client, host_id, job_id, jail_name=jail_name)
        if job["state"] != "unconfirmed":
            raise ArcanaError("invalid_state", "Rollback requires an unconfirmed job.")
        inputs = {"undo": job_id}
        result["job_id"] = job_id
    else:
        batch = _changes(changes, jail_name, safe_timeout)
        inputs = {"change": batch}
        result["changes"] = [_summary(change) for change in batch]
    try:
        response = await _request(client, "POST", root + "/arcana-jobs:dry-run",
                                  body={INPUT: inputs}, job_rpc=True)
    except ArcanaError as error:
        if error.code == "outcome_unknown":
            raise ArcanaError("unavailable", "Arcana could not return a preview.") from None
        raise
    out = {} if response["status"] == 204 else _output(response)
    steps = _steps(out)
    notes = _notes(out)
    return {**result, **steps, **notes, "status": response["status"],
            "preview_available": bool(steps["steps"] or notes["notes"]),
            "would_fail": bool(steps["failed_steps"] or notes["failure_notes"])}


async def submit(client, host_id, changes, *, jail_name=None, safe_timeout=None, confirm):
    root = _scope(host_id, jail_name)
    _confirm("submit", host_id, jail_name, confirm)
    batch = _changes(changes, jail_name, safe_timeout)
    response = await _mutate(client, root + "/arcana-jobs:submit",
                             {"change": batch}, job_rpc=True)
    try:
        ids = _output(response).get("id")
    except ArcanaError:
        raise _unknown() from None
    if (not isinstance(ids, list) or len(ids) != len(batch)
            or not all(map(_job_id, ids)) or len(set(ids)) != len(ids)):
        raise _unknown()
    return {"host_id": host_id, "jail_name": jail_name, "job_ids": ids}


async def transition(client, host_id, job_id, action, *, jail_name=None, confirm):
    root = _scope(host_id, jail_name)
    path = _job_path(root, job_id)
    states = {"confirm": ("unconfirmed",), "cancel": ("queued", "running", "unconfirmed"),
              "rollback": ("unconfirmed",)}
    if action not in states:
        raise _invalid("Choose confirm, cancel, or rollback.")
    _confirm(action, host_id, jail_name, confirm, job_id)
    job = await inspect(client, host_id, job_id, jail_name=jail_name)
    if job["state"] not in states[action]:
        raise ArcanaError("invalid_state", "This action is unavailable in the current job state.")
    response = await _mutate(client, path + ("/confirm" if action == "confirm" else "/cancel"), {})
    result = {"host_id": host_id, "jail_name": jail_name, "job_id": job_id,
              "action": action, "acknowledged": True, "status": response["status"]}
    if response["status"] == 204:
        return result
    try:
        state = _output(response).get("state")
    except ArcanaError:
        raise _unknown() from None
    if state not in JOB_STATES:
        raise _unknown()
    return {**result, "state": state}


def register(server, factory, require_access, read_only, submit_annotation, write_scope,
             *, writable=True, scope_meta=None):
    """Register native job tools for a full-access MCP server."""
    async def call(operation, *args, scope=None, **options):
        require_access(scope)
        try:
            async with factory() as client:
                return await operation(client, *args, **options)
        except ArcanaError as error:
            raise ToolError(f"{error.code}: {error.message}") from None

    @server.tool(annotations=read_only)
    async def get_job(host_id: str, job_id: str, jail_name: str | None = None,
                      include_trace: bool = False) -> dict[str, Any]:
        """Read one native job's status and optional redacted trace by exact host, jail and ID."""
        return await call(inspect, host_id, job_id, jail_name=jail_name,
                          include_trace=include_trace)

    if not writable:
        return

    meta = scope_meta(write_scope) if scope_meta is not None else None

    @server.tool(annotations=read_only, meta=meta)
    async def preview_job(host_id: str, changes: list[dict[str, Any]] | None = None,
                          jail_name: str | None = None, safe_timeout: StrictInt | None = None,
                          job_id: str | None = None) -> dict[str, Any]:
        """Dry-run a native job batch, or preview undo of an unconfirmed job by ID."""
        return await call(preview, host_id, changes, jail_name=jail_name,
                          safe_timeout=safe_timeout, job_id=job_id, scope=write_scope)

    @server.tool(annotations=submit_annotation, meta=meta)
    async def submit_job(host_id: str, changes: list[dict[str, Any]], confirm: str,
                         jail_name: str | None = None,
                         safe_timeout: StrictInt | None = None) -> dict[str, Any]:
        """Queue native changes in order. Confirm 'submit host=ID' with '/jail=NAME' for a jail."""
        return await call(submit, host_id, changes, jail_name=jail_name, confirm=confirm,
                          safe_timeout=safe_timeout, scope=write_scope)

    @server.tool(annotations=submit_annotation, meta=meta)
    async def confirm_job(host_id: str, job_id: str, confirm: str,
                          jail_name: str | None = None) -> dict[str, Any]:
        """Keep an unconfirmed change. Confirm 'confirm host=ID[/jail=NAME]/job=JOB_ID'."""
        return await call(transition, host_id, job_id, "confirm", jail_name=jail_name,
                          confirm=confirm, scope=write_scope)

    @server.tool(annotations=submit_annotation, meta=meta)
    async def cancel_job(host_id: str, job_id: str, confirm: str,
                         jail_name: str | None = None) -> dict[str, Any]:
        """Cancel a queued job, or request cancellation or undo if already running or unconfirmed."""
        return await call(transition, host_id, job_id, "cancel", jail_name=jail_name,
                          confirm=confirm, scope=write_scope)

    @server.tool(annotations=submit_annotation, meta=meta)
    async def rollback_job(host_id: str, job_id: str, confirm: str,
                           jail_name: str | None = None) -> dict[str, Any]:
        """Request undo of an unconfirmed job. Confirm 'rollback host=ID[/jail=NAME]/job=JOB_ID'."""
        return await call(transition, host_id, job_id, "rollback", jail_name=jail_name,
                          confirm=confirm, scope=write_scope)
