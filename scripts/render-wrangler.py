#!/usr/bin/env python3
"""Render the deployable Wrangler config from crates/worker/wrangler.toml.

The committed file holds placeholders (hostnames, Access audience tags, the D1
id) because they belong to one person's account. The deploy workflow passes the
real values as environment variables and this script writes a copy with them
filled in, the Worker's custom domains added, and the build command pinned to the
worker-build the workflow already installed. It refuses to run if a value is
missing or still looks like a placeholder, or if the template no longer has the
line it expects to replace, so a bad config fails before anything is deployed.

Usage: render-wrangler.py <template.toml> <output.toml>
"""
import os
import re
import sys

HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
EMAIL = re.compile(r"^[^@\s\"\\]+@[^@\s\"\\]+\.[^@\s\"\\]+$")
AUD = re.compile(r"^[0-9a-f]{64}$")
PLACEHOLDER_MARKERS = ("example.com", "replace-with", "you@example", "00000000-0000")


def fail(msg):
    sys.exit(f"render-wrangler: {msg}")


def need(name, pattern, what):
    v = os.environ.get(name, "").strip()
    if not v:
        fail(f"{name} is not set ({what})")
    if not pattern.match(v):
        fail(f"{name} does not look right ({what})")
    if any(m in v for m in PLACEHOLDER_MARKERS):
        fail(f"{name} still holds a placeholder")
    return v


def replace_once(text, pattern, repl, label):
    new, n = re.subn(pattern, lambda _m: repl, text, flags=re.M)
    if n != 1:
        fail(f"expected exactly one {label} line in the template, found {n}")
    return new


def render(text, env=None):
    values = {
        "GATEWAY_HOST": need("GATEWAY_HOST", HOST, "the gateway hostname, e.g. gw.example.org"),
        "ADMIN_HOST": need("ADMIN_HOST", HOST, "the admin hostname"),
        "ACCESS_TEAM_DOMAIN": need("ACCESS_TEAM_DOMAIN", re.compile(r"^[a-z0-9-]+\.cloudflareaccess\.com$"), "<team>.cloudflareaccess.com"),
        "ACCESS_AUD_CONSENT": need("ACCESS_AUD_CONSENT", AUD, "the consent Access application's 64-character audience tag"),
        "ACCESS_AUD_ADMIN": need("ACCESS_AUD_ADMIN", AUD, "the admin Access application's 64-character audience tag"),
        "OWNER_EMAIL": need("OWNER_EMAIL", EMAIL, "the one email Access admits"),
    }
    if values["GATEWAY_HOST"] == values["ADMIN_HOST"]:
        fail("GATEWAY_HOST and ADMIN_HOST must differ")
    if values["ACCESS_AUD_CONSENT"] == values["ACCESS_AUD_ADMIN"]:
        fail("the two Access audience tags must differ (C20)")
    d1 = need("D1_DATABASE_ID", UUID, "the id printed by `wrangler d1 create yugate`")

    for key, v in values.items():
        text = replace_once(text, rf'^{key} = ".*"$', f'{key} = "{v}"', key)
    text = replace_once(
        text,
        r'^database_id = ".*".*$',
        f'database_id = "{d1}"',
        "database_id",
    )
    text = replace_once(
        text,
        r'^command = ".*"$',
        'command = "worker-build --release --panic-unwind"',
        "build command",
    )
    routes = (
        "routes = ["
        f'{{ pattern = "{values["GATEWAY_HOST"]}", custom_domain = true }}, '
        f'{{ pattern = "{values["ADMIN_HOST"]}", custom_domain = true }}'
        "]"
    )
    text = replace_once(text, r"^preview_urls = false$", "preview_urls = false\n" + routes, "preview_urls")
    return text


def main():
    if len(sys.argv) != 3:
        fail("usage: render-wrangler.py <template.toml> <output.toml>")
    with open(sys.argv[1], encoding="utf-8") as f:
        out = render(f.read())
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        f.write(out)


if __name__ == "__main__":
    main()
