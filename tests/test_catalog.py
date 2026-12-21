import json
from pathlib import Path
import runpy
import subprocess
import sys

from arcana_mcp import catalog


def test_catalog_generator_indexes_registry_jobs(tmp_path):
    files = {
        "www/arcana-console/console.h": '#define CYANG_DATA "/restconf/data/arcana-console:"\n',
        "www/arcana-console/routes.c": (
            'const struct route routes[] = {\n'
            '\t{ CYANG_DATA "settings", api_settings, NULL, HTTP_METHOD_GET },\n'
            '};\n'
        ),
        "www/arcana-console/cnodes.c": (
            '#define CD CYANG_DATA\n'
            'static const struct cnode cnodes[] = {\n'
            '\t{ CD "settings", false, W, W, T_ANY, TK_READ },\n'
            '};\n'
        ),
        "share/arcana/yang-ops": "# Console operations\nsettings arcana-console@2026-11-05\n",
        "share/yang/arcana-console@2026-11-05.yang": "module arcana-console {}\n",
        "share/arcana/arcana.yaml": "wire schema\n",
        "share/arcana/jobs.awk": (
            'BEGIN { if (out != "json") exit 1 }\n'
            'FILENAME == "arcana.yaml" { if ($0 == "wire schema") wire = 1; next }\n'
            'FILENAME == "jobs.yaml" && wire && FNR == 1 { print }\n'
        ),
    }
    job = {
        "kind": "example-kind",
        "title": "Example job",
        "needs": ["verb"],
        "uses": ["args"],
        "values": {"verb": ["show", "clear"]},
        "destroys": "verb=clear",
    }
    field = {"field": "example_count", "type": "number", "label": "Count"}
    files["share/arcana/jobs.yaml"] = (
        json.dumps({"fields": [field], "kinds": [job]}) + "\n"
        "fields:\n  - field: example_count\n    range: 1-42\n"
        "kinds:\n  - kind: example-kind\n    host: Example runs on the host.\n"
    )
    for name, content in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    script = Path(__file__).resolve().parents[1] / "scripts/catalog.py"
    result = subprocess.run(
        [sys.executable, str(script), str(tmp_path)], check=True, capture_output=True, text=True,
    )
    generated = tmp_path / "catalog.py"
    generated.write_text(result.stdout, encoding="utf-8")
    data = runpy.run_path(str(generated))
    settings = "/restconf/data/arcana-console:settings"
    assert data["ROUTES"] == ((settings, "api_settings", ["GET"]),)
    assert data["NODES"] == ((settings, False, "owner", "owner", "any", "read"),)
    assert data["OPERATIONS"] == (("settings", "arcana-console@2026-11-05"),)
    assert data["MODULES"] == ("arcana-console@2026-11-05",)
    assert data["JOB_KINDS"] == ({**job, "host": "Example runs on the host."},)
    assert data["JOB_FIELDS"] == ({**field, "range": [1, 42]},)


def test_generated_catalog_describes_builder_and_guest_jobs():
    kinds = {job["kind"]: job for job in catalog.JOB_KINDS}
    assert len(kinds) == len(catalog.JOB_KINDS)
    fields = {field["field"]: field for field in catalog.JOB_FIELDS}
    assert fields["fib"]["range"] == [0, 65535]
    assert fields["route_name"]["type"] == "list"
    assert kinds["bhyve"]["host"]
    assert "image" in kinds["poudriere"]["values"]["verb"]
    assert kinds["bhyve"]["needs"] == ["verb", "args"]
    assert kinds["bhyve"]["values"]["verb"] == ["create", "start", "stop", "remove"]
    assert kinds["bhyve"]["destroys"] == "verb=stop|remove"
    assert ("builder-images", "arcana-builder@2026-10-17") in catalog.OPERATIONS
    assert ("bhyve", "arcana-builder@2026-10-17") in catalog.OPERATIONS
