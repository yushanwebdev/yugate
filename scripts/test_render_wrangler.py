#!/usr/bin/env python3
"""Checks for render-wrangler.py: good input renders, bad input refuses."""
import importlib.util
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import tomllib

here = pathlib.Path(__file__).parent
template = here.parent / "crates/worker/wrangler.toml"
GOOD = {
    "GATEWAY_HOST": "gw.yushanweb.dev",
    "ADMIN_HOST": "gw-admin.yushanweb.dev",
    "ACCESS_TEAM_DOMAIN": "myteam.cloudflareaccess.com",
    "ACCESS_AUD_CONSENT": "a" * 64,
    "ACCESS_AUD_ADMIN": "b" * 64,
    "OWNER_EMAIL": "me@mail.test",
    "D1_DATABASE_ID": "12345678-1234-1234-1234-123456789abc",
}


def run(env_over=None, drop=()):
    env = {k: v for k, v in os.environ.items() if k not in GOOD}
    env.update({k: v for k, v in GOOD.items() if k not in drop})
    env.update(env_over or {})
    with tempfile.TemporaryDirectory() as d:
        out = pathlib.Path(d) / "out.toml"
        p = subprocess.run(
            [sys.executable, str(here / "render-wrangler.py"), str(template), str(out)],
            env=env, capture_output=True, text=True,
        )
        return p, (out.read_text() if out.exists() else None)


p, text = run()
assert p.returncode == 0, p.stderr
cfg = tomllib.loads(text)  # still valid TOML
assert cfg["vars"]["GATEWAY_HOST"] == "gw.yushanweb.dev"
assert cfg["vars"]["ACCESS_AUD_ADMIN"] == "b" * 64
assert cfg["d1_databases"][0]["database_id"] == GOOD["D1_DATABASE_ID"]
assert cfg["build"]["command"] == "worker-build --release --panic-unwind"
assert cfg["routes"] == [
    {"pattern": "gw.yushanweb.dev", "custom_domain": True},
    {"pattern": "gw-admin.yushanweb.dev", "custom_domain": True},
], cfg["routes"]
assert cfg["workers_dev"] is False and cfg["preview_urls"] is False
assert "example.com" not in text and "replace-with" not in text
assert cfg["triggers"]["crons"] and cfg["assets"]["run_worker_first"] is True
# Everything else in the template is untouched.
orig = tomllib.loads(template.read_text())
for k in ("durable_objects", "migrations", "compatibility_flags", "assets", "triggers"):
    assert cfg[k] == orig[k], k

for name in GOOD:
    p, text = run(drop=(name,))
    assert p.returncode != 0 and name in p.stderr and text is None, name
for over, why in [
    ({"GATEWAY_HOST": "gw.example.com"}, "placeholder host"),
    ({"GATEWAY_HOST": "GW_bad host"}, "not a hostname"),
    ({"ADMIN_HOST": GOOD["GATEWAY_HOST"]}, "same host"),
    ({"ACCESS_AUD_ADMIN": GOOD["ACCESS_AUD_CONSENT"]}, "same audience"),
    ({"ACCESS_AUD_CONSENT": "short"}, "short audience"),
    ({"ACCESS_TEAM_DOMAIN": "evil.example.net"}, "not an Access domain"),
    ({"OWNER_EMAIL": 'a"b@x.test'}, "quote in email"),
    ({"D1_DATABASE_ID": "00000000-0000-0000-0000-000000000000"}, "placeholder id"),
    ({"D1_DATABASE_ID": "nope"}, "not a uuid"),
    ({"GATEWAY_HOST": 'gw.test"\ninjected = 1'}, "injection"),
]:
    p, text = run(over)
    assert p.returncode != 0 and text is None, why

# A template that lost a line the script edits is refused, not half-rendered.
with tempfile.TemporaryDirectory() as d:
    broken = pathlib.Path(d) / "t.toml"
    broken.write_text(re.sub(r"^database_id.*$", "", template.read_text(), flags=re.M))
    env = {**os.environ, **GOOD}
    p = subprocess.run([sys.executable, str(here / "render-wrangler.py"), str(broken), str(pathlib.Path(d) / "o.toml")], env=env, capture_output=True, text=True)
    assert p.returncode != 0 and "database_id" in p.stderr
print("render-wrangler: all checks passed")
