#!/usr/bin/env python3
"""Mechanical checks that keep agent docs from drifting away from the code.

    python3 scripts/check-docs.py check   # links, @imports, env vars (no dependencies, fast)
    python3 scripts/check-docs.py run     # run the `sh bootstrap` then `sh verify` blocks in AGENTS.md

`check`
  - Every local Markdown link and every CLAUDE.md / AGENTS.md `@path` import resolves.
  - Every env var the code reads is listed in `.env.example`, with a comment saying what it does.
  - Nothing under `.scratch/` is committed, and no task research, plans, notes or handoff files sit
    at the repository root (they belong in `docs/work/` or `.scratch/`). Only root-level files are
    judged by name, so `src/content/pricing-plans.md` is fine. A root file that must stay
    temporarily, such as a migration plan coordinating several PRs, can opt out in its first 5
    lines with:
        <!-- keep-in-repo: owner=@someone until=<condition for deleting it> -->

`run`
  - Runs the fenced blocks tagged `sh bootstrap` and `sh verify` in the root AGENTS.md, in that
    order, as one bash script. If a documented command is renamed or broken, CI fails, so the
    instructions agents rely on stay runnable. Blocks holding only comments are skipped.

Prose is deliberately not judged: factual claims get reviewed alongside the code change.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

SKIP_DIRS = {
    ".git", "node_modules", "vendor", "dist", "build", "out", "target", "coverage",
    ".scratch", ".wrangler", ".vitest", ".venv", "venv", "__pycache__", ".next", ".nuxt", ".svelte-kit", ".turbo",
    # Installed agent skills carry templates whose links only resolve once copied into place.
    ".agents", ".claude", ".codex", ".cursor", ".gemini",
}
IMPORT_FILES = {"CLAUDE.md", "CLAUDE.local.md", "AGENTS.md"}

LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
IMPORT_RE = re.compile(r"(?:^|\s)@([^\s`]+)")
FENCE_RE = re.compile(r"^\s*(```|~~~)(.*)$")
INLINE_CODE_RE = re.compile(r"`[^`]*`")
COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)

CODE_EXTS = {
    ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".astro",
    ".py", ".rb", ".go", ".rs", ".java", ".kt", ".php", ".ex", ".exs", ".cs", ".swift",
}
VAR = r"([A-Z][A-Z0-9_]*)"
ENV_READ_RES = [
    re.compile(p)
    for p in (
        rf"process\.env\.{VAR}",
        rf"process\.env\[\s*['\"]{VAR}['\"]\s*\]",
        rf"import\.meta\.env\.{VAR}",
        rf"os\.environ\[\s*['\"]{VAR}['\"]\s*\]",
        rf"os\.environ\.get\(\s*['\"]{VAR}['\"]",
        rf"os\.getenv\(\s*['\"]{VAR}['\"]",
        rf"ENV\[\s*['\"]{VAR}['\"]\s*\]",
        rf"ENV\.fetch\(\s*['\"]{VAR}['\"]",
        rf"os\.Getenv\(\s*\"{VAR}\"",
        rf"env::var\(\s*\"{VAR}\"",
        rf"System\.getenv\(\s*\"{VAR}\"",
        rf"Deno\.env\.get\(\s*['\"]{VAR}['\"]",
        rf"\bgetenv\(\s*['\"]{VAR}['\"]",
        rf"GetEnvironmentVariable\(\s*\"{VAR}\"",
    )
]
# Set by the runtime or platform, not by the project.
BUILTIN_ENV = {
    "NODE_ENV", "CI", "PATH", "HOME", "PWD", "USER", "SHELL", "TZ", "LANG",
    "MODE", "DEV", "PROD", "SSR", "BASE_URL",  # Vite
}
ENV_KEY_RE = re.compile(r"^\s*#?\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=")


def walk(root: Path, suffixes: set[str]):
    for path in root.rglob("*"):
        if path.suffix in suffixes and path.is_file():
            if not any(part in SKIP_DIRS for part in path.relative_to(root).parts):
                yield path


def prose_lines(text: str):
    """Yield (line_no, line) outside fenced code blocks and HTML comments, inline code removed."""
    text = COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n"), text)
    in_fence = False
    for no, line in enumerate(text.splitlines(), 1):
        if FENCE_RE.match(line):
            in_fence = not in_fence
            continue
        if not in_fence:
            yield no, INLINE_CODE_RE.sub("", line)


def is_local(target: str) -> bool:
    return not (
        target.startswith(("http://", "https://", "mailto:", "tel:", "#", "<"))
        or re.match(r"^[a-z][a-z0-9+.-]*:", target)
    )


def resolve(base: Path, target: str, root: Path) -> Path:
    target = target.split("#", 1)[0].split("?", 1)[0]
    if target.startswith("/"):
        return root / target.lstrip("/")
    return (base.parent / target).resolve()


def check_links(root: Path) -> list[str]:
    errors = []
    for md in walk(root, {".md"}):
        rel = md.relative_to(root)
        for no, line in prose_lines(md.read_text(encoding="utf-8")):
            for target in LINK_RE.findall(line):
                if is_local(target) and target.split("#", 1)[0]:
                    if not resolve(md, target, root).exists():
                        errors.append(f"{rel}:{no}: broken link -> {target}")
            if md.name in IMPORT_FILES:
                for target in IMPORT_RE.findall(line):
                    if target.startswith("~/"):
                        continue  # personal imports live outside the repo
                    if not resolve(md, target, root).exists():
                        errors.append(f"{rel}:{no}: missing @import -> {target}")
    return errors


def check_env(root: Path) -> list[str]:
    used: dict[str, str] = {}
    for src in walk(root, CODE_EXTS):
        text = src.read_text(encoding="utf-8", errors="ignore")
        for regex in ENV_READ_RES:
            for match in regex.finditer(text):
                var = match.group(1)
                if var not in BUILTIN_ENV and var not in used:
                    line = text.count("\n", 0, match.start()) + 1
                    used[var] = f"{src.relative_to(root)}:{line}"

    example = root / ".env.example"
    if not example.exists():
        if not used:
            return []
        return [f".env.example is missing but the code reads {', '.join(sorted(used))}"]

    documented: set[str] = set()
    errors = []
    lines = example.read_text(encoding="utf-8").splitlines()
    for i, line in enumerate(lines):
        m = ENV_KEY_RE.match(line)
        if not m:
            continue
        documented.add(m.group(1))
        prev = lines[i - 1].strip() if i else ""
        described = (prev.startswith("#") and not ENV_KEY_RE.match(prev)) or " #" in line.split("=", 1)[1]
        if not described:
            errors.append(f".env.example:{i + 1}: {m.group(1)} has no comment saying what it does")

    for var, where in sorted(used.items()):
        if var not in documented:
            errors.append(f"{where}: reads {var}, which is not in .env.example")
    return errors


def fenced_blocks(text: str, tag: str) -> list[str]:
    """Return the bodies of fenced blocks whose info string includes `tag`, e.g. ```sh verify."""
    blocks, body, inside = [], [], False
    for line in text.splitlines():
        m = FENCE_RE.match(line)
        if m and not inside:
            inside, capture, body = True, tag in m.group(2).split(), []
        elif m and inside:
            inside = False
            if capture:
                blocks.append("\n".join(body))
        elif inside:
            body.append(line)
    return blocks


TASK_FILE_RE = re.compile(
    r"(^|[-_.])(plans?|research|notes|progress|handoff|scratch)([-_.]|$)", re.IGNORECASE
)
TASK_FILE_EXTS = {".md", ".txt", ".markdown"}
KEEP_RE = re.compile(r"<!--\s*keep-in-repo:.*\bowner=\S+.*\buntil=\S+.*-->")


def tracked_files(root: Path) -> list[str]:
    """Committed files only, so local untracked notes don't trip the check."""
    try:
        out = subprocess.run(
            ["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True
        ).stdout.decode()
        return [f for f in out.split("\0") if f]
    except (OSError, subprocess.CalledProcessError):
        return []  # not a git checkout; nothing committed to check


def check_task_files(root: Path) -> list[str]:
    errors = []
    for rel in tracked_files(root):
        path = Path(rel)
        if path.parts[0] == ".scratch":
            errors.append(f"{rel}: .scratch/ is for local notes only; remove it from git")
            continue
        if len(path.parts) != 1 or path.suffix.lower() not in TASK_FILE_EXTS:
            continue
        if not TASK_FILE_RE.search(path.stem) or re.search(r"release[-_. ]?notes", path.stem, re.I):
            continue
        head = "\n".join((root / rel).read_text(encoding="utf-8", errors="ignore").splitlines()[:5])
        if not KEEP_RE.search(head):
            errors.append(
                f"{rel}: looks like a task plan/research/notes file. Move it to docs/work/"
                " or .scratch/, or add <!-- keep-in-repo: owner=... until=... -->"
            )
    return errors


def run_commands(root: Path) -> int:
    agents = root / "AGENTS.md"
    if not agents.exists():
        print("No AGENTS.md; nothing to run.")
        return 0
    text = agents.read_text(encoding="utf-8")
    script: list[str] = []
    for tag in ("bootstrap", "verify"):
        for block in fenced_blocks(text, tag):
            for line in block.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if "TODO" in stripped:
                    print(f"AGENTS.md `sh {tag}` block still has a TODO: {stripped}")
                    return 1
                script.append(line)
    if not script:
        print("No commands in the `sh bootstrap` / `sh verify` blocks yet; skipping.")
        return 0
    print("Running documented commands from AGENTS.md:\n" + "\n".join(f"  {c}" for c in script), flush=True)
    result = subprocess.run(["bash", "-c", "set -euxo pipefail\n" + "\n".join(script)], cwd=root)
    if result.returncode:
        print("A documented command failed. Fix the command or update AGENTS.md.")
    return result.returncode


def main() -> int:
    args = sys.argv[1:]
    mode = args.pop(0) if args and args[0] in {"check", "run"} else "check"
    root = Path(args[0] if args else ".").resolve()

    if mode == "run":
        return run_commands(root)

    errors = check_links(root) + check_env(root) + check_task_files(root)
    if errors:
        print("Doc check failed:\n" + "\n".join(f"  {e}" for e in errors))
        return 1
    print("Doc check passed: links, @imports, env vars and task files are fine.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
