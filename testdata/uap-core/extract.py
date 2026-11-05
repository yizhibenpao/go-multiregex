"""Build the pinned source JSON; developer-only PyYAML SafeLoader, not a Go dependency."""
import hashlib
import json
import sys
from pathlib import Path

source, output = map(Path, sys.argv[1:])
expected = {
    "regexes.yaml": "acf2c9af91158a00c444c3b795e7769f8af3d894106327a299c70bd64a81c8e6",
    "test_ua.yaml": "029128e0f2e505501cf303ce21464d974faafab6f6309434d28ea7e32be9e169",
    "test_os.yaml": "d3d00b2ed4e7240048fe574c4b530e0c41c15cd8ce852da8ab78c4ec76ba2e67",
    "test_device.yaml": "6b58ec93361cb6f23660f01ffbde8064f3c402fa35e0276665251e228c90177f",
}
for name, digest in expected.items():
    actual = hashlib.sha256((source / name).read_bytes()).hexdigest()
    if actual != digest:
        raise ValueError(f"not the pinned original source: {name}: {actual}")

import yaml

definitions = yaml.load(
    (source / "regexes.yaml").read_text(encoding="utf-8"), Loader=yaml.SafeLoader
)
groups = []
for name, file in (
    ("user_agent_parsers", "test_ua.yaml"),
    ("os_parsers", "test_os.yaml"),
    ("device_parsers", "test_device.yaml"),
):
    rules = []
    for item in definitions[name]:
        flags = item.get("regex_flag", "")
        if flags not in ("", "i"):
            raise ValueError(f"unaccounted source flag: {flags!r}")
        rules.append({"pattern": item["regex"], "flags": flags})
    cases = yaml.load(
        (source / file).read_text(encoding="utf-8"), Loader=yaml.SafeLoader
    )["test_cases"]
    groups.append(
        {"name": name, "rules": rules, "cases": [c["user_agent_string"] for c in cases]}
    )
output.write_text(
    json.dumps(
        {
            "commit": "73e7340c3ed8055051607b296bf46ead7aa5f19e",
            "files": expected,
            "groups": groups,
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    + "\n",
    encoding="utf-8",
)
