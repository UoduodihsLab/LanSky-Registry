#!/usr/bin/env python3
"""Security auditor for LanPlayer-Registry pull requests.

Never auto-merges. Downloads referenced .lanplugin.zip archives, verifies SHA-256,
scans for Zip Slip / symlinks / manifest mismatches, highlights sensitive permissions,
and generates a text diff against the previous version when updating an existing plugin.
"""
from __future__ import annotations
import argparse
import difflib
import hashlib
import json
import re
import stat
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGINS_DIR = ROOT / "plugins"
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_BYTES = 32 * 1024 * 1024
HIGH_RISK_PERMS = {"fs", "net", "system"}
TEXT_EXTS = {".json", ".js", ".py", ".sh", ".txt", ".md", ".css", ".html", ".svg", ".toml", ".yaml", ".yml"}
USER_AGENT = "LanPlayer-Registry-Auditor/3.0"


def download_and_hash(url: str, dest: Path) -> tuple[str, int]:
    if not url.startswith("https://"):
        raise ValueError(f"downloadUrl must use HTTPS: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    hasher = hashlib.sha256()
    total = 0
    with urllib.request.urlopen(req, timeout=30) as resp, dest.open("wb") as out:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_BYTES:
                raise ValueError(f"Archive exceeds 32 MB limit ({total} bytes)")
            out.write(chunk)
            hasher.update(chunk)
    return hasher.hexdigest().lower(), total


def inspect_archive(zip_path: Path, expected_id: str) -> tuple[dict, list[tuple[str, int, bool]], dict[str, str]]:
    files_info = []
    text_contents = {}
    with tempfile.TemporaryDirectory(prefix="lp-audit-") as tmp:
        tmp_path = Path(tmp).resolve()
        with zipfile.ZipFile(zip_path, "r") as zf:
            for info in zf.infolist():
                name = info.filename
                if name.startswith("/") or name.startswith("\\") or ".." in Path(name).parts:
                    raise ValueError(f"Unsafe archive path (Zip Slip): {name}")
                if "__MACOSX" in Path(name).parts:
                    raise ValueError(f"Forbidden __MACOSX metadata in archive: {name}")
                mode = (info.external_attr >> 16) & 0o170000
                if mode == stat.S_IFLNK:
                    raise ValueError(f"Symlink forbidden in archive: {name}")
                dest_check = (tmp_path / name).resolve()
                if tmp_path != dest_check and tmp_path not in dest_check.parents:
                    raise ValueError(f"Archive path escapes extraction root: {name}")
                if not info.is_dir():
                    is_exec = bool((info.external_attr >> 16) & 0o111)
                    files_info.append((name, info.file_size, is_exec))
            zf.extractall(tmp_path)

        bundle = None
        if (tmp_path / "manifest.json").is_file():
            bundle = tmp_path
        else:
            cands = [p for p in tmp_path.iterdir() if p.is_dir() and (p / "manifest.json").is_file()]
            if len(cands) == 1:
                bundle = cands[0]
        if bundle is None:
            raise ValueError("Archive does not contain a valid manifest.json")

        manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
        if manifest.get("schemaVersion") != 3:
            raise ValueError(f"manifest.json must declare schemaVersion: 3 (got {manifest.get('schemaVersion')})")
        if manifest.get("id") != expected_id:
            raise ValueError(f"manifest.json id '{manifest.get('id')}' != registry id '{expected_id}'")

        for f in sorted(bundle.rglob("*")):
            if f.is_file() and f.suffix.lower() in TEXT_EXTS and f.stat().st_size <= 512 * 1024:
                rel = f.relative_to(bundle).as_posix()
                try:
                    text_contents[rel] = f.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    pass

    return manifest, files_info, text_contents


def load_previous_entry(base_ref: str, rel_path: str) -> dict | None:
    res = subprocess.run(["git", "show", f"{base_ref}:{rel_path}"], cwd=ROOT, text=True, capture_output=True)
    if res.returncode != 0:
        return None
    try:
        return json.loads(res.stdout)
    except Exception:
        return None


def compute_text_diff(old_texts: dict[str, str], new_texts: dict[str, str]) -> str:
    all_keys = sorted(set(old_texts) | set(new_texts))
    chunks = []
    for k in all_keys:
        a = old_texts.get(k, "").splitlines(keepends=True)
        b = new_texts.get(k, "").splitlines(keepends=True)
        if a == b:
            continue
        diff = list(difflib.unified_diff(a, b, fromfile=f"old/{k}", tofile=f"new/{k}", n=2))
        chunks.extend(diff)
    text = "".join(chunks)
    if len(text) > 12000:
        text = text[:12000] + "\n... (diff truncated at 12,000 chars — inspect archive locally)\n"
    return text


def audit_plugin(plugin_file: Path, base_ref: str | None) -> tuple[bool, str]:
    entry = json.loads(plugin_file.read_text(encoding="utf-8"))
    pid = str(entry.get("id") or "").strip()
    if not SAFE_ID_RE.match(pid) or plugin_file.stem != pid:
        raise ValueError(f"Invalid id '{pid}' or filename mismatch '{plugin_file.name}'")

    dl = str(entry.get("downloadUrl") or "").strip()
    expected_sha = str(entry.get("sha256") or "").strip().lower()
    if not SHA256_RE.match(expected_sha):
        raise ValueError(f"Invalid sha256 in {plugin_file.name}")

    with tempfile.TemporaryDirectory(prefix="lp-dl-") as tmp:
        zip_path = Path(tmp) / f"{pid}.lanplugin.zip"
        actual_sha, size_bytes = download_and_hash(dl, zip_path)
        if actual_sha != expected_sha:
            raise ValueError(f"SHA-256 mismatch for {pid}: expected {expected_sha}, actual {actual_sha}")

        manifest, files_info, new_texts = inspect_archive(zip_path, pid)

        # Verify manifest <-> registry parity
        if str(manifest.get("version")) != str(entry.get("version")):
            raise ValueError(f"Version mismatch: registry={entry.get('version')} vs manifest={manifest.get('version')}")
        if manifest.get("mode") != entry.get("mode"):
            raise ValueError(f"Mode mismatch: registry={entry.get('mode')} vs manifest={manifest.get('mode')}")
        if manifest.get("layer") != entry.get("layer"):
            raise ValueError(f"Layer mismatch: registry={entry.get('layer')} vs manifest={manifest.get('layer')}")
        reg_perms = set(entry.get("permissions") or [])
        mf_perms = set(manifest.get("permissions") or [])
        if reg_perms != mf_perms:
            raise ValueError(f"Permissions mismatch: registry={sorted(reg_perms)} vs manifest={sorted(mf_perms)}")

        warnings = []
        if entry.get("mode") in ("external", "hybrid"):
            warnings.append(f"⚠️ **Executable subprocess mode (`{entry.get('mode')}`)** — manually review command script `{manifest.get('command')}`!")
        risky = sorted(reg_perms & HIGH_RISK_PERMS)
        if risky:
            warnings.append(f"⚠️ **Sensitive permissions requested**: {', '.join(f'`{p}`' for p in risky)}")
        if entry.get("official"):
            warnings.append("🛡️ Marked `official: true` — confirm this is an official UoduodihsLab plugin.")
        if entry.get("autoInstall"):
            warnings.append("🚨 Marked `autoInstall: true` — confirm only trusted core catalog service uses this.")

        lines = [
            f"### `{pid}` `v{entry.get('version')}` — ✅ Security Checks Passed",
            f"- **Mode / Layer**: `{entry.get('mode')}` / `{entry.get('layer')}`",
            f"- **Archive Size**: `{size_bytes:,}` bytes",
            f"- **SHA-256**: `{actual_sha}` (exact match)",
            f"- **Download URL**: `{dl}`",
            f"- **Permissions**: {', '.join(f'`{p}`' for p in sorted(reg_perms)) or '`none`'}",
        ]
        if warnings:
            lines.append("")
            lines.extend(f"> {w}" for w in warnings)

        lines.append("")
        lines.append("<details><summary>Archive file list</summary>")
        lines.append("")
        for fname, fsize, fexec in files_info:
            flag = " *(executable)*" if fexec else ""
            lines.append(f"- `{fname}` ({fsize:,} B){flag}")
        lines.append("</details>")

        # If updating an existing plugin in a PR, compute diff against base_ref
        if base_ref:
            rel_path = plugin_file.relative_to(ROOT).as_posix()
            prev = load_previous_entry(base_ref, rel_path)
            if prev and prev.get("downloadUrl") and prev.get("sha256") != expected_sha:
                try:
                    old_zip = Path(tmp) / f"{pid}-old.lanplugin.zip"
                    download_and_hash(prev["downloadUrl"], old_zip)
                    _, _, old_texts = inspect_archive(old_zip, pid)
                    diff_text = compute_text_diff(old_texts, new_texts)
                    if diff_text:
                        lines.append("")
                        lines.append(f"<details><summary>Code diff vs v{prev.get('version')}</summary>")
                        lines.append("")
                        lines.append("```diff")
                        lines.append(diff_text.rstrip())
                        lines.append("```")
                        lines.append("</details>")
                except Exception as exc:
                    lines.append(f"\n> ⚠️ Could not diff against previous release: `{exc}`")

        return True, "\n".join(lines)


def changed_plugin_files(base_ref: str) -> list[Path]:
    res = subprocess.run(
        ["git", "diff", "--name-only", "--diff-filter=AM", f"{base_ref}...HEAD", "--", "plugins/"],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=True,
    )
    return [ROOT / line.strip() for line in res.stdout.splitlines() if line.strip().endswith(".json")]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--all", action="store_true", help="Audit every plugins/*.json file")
    parser.add_argument("--base", default=None, help="Git base ref for PR diff auditing (e.g. origin/main)")
    parser.add_argument("--report", default=None, help="Optional Markdown report output path")
    args = parser.parse_args()

    if args.all:
        targets = sorted(PLUGINS_DIR.glob("*.json"))
    elif args.base:
        targets = changed_plugin_files(args.base)
    else:
        targets = sorted(PLUGINS_DIR.glob("*.json"))

    sections = [
        "## 🛡️ LanPlayer Registry Security Audit Report",
        "",
        "> **Human review required**: This workflow only verifies integrity and security boundaries. Merging is strictly restricted to `@Uoduodihs`.",
        "",
    ]
    ok = True

    if not targets:
        sections.append("_No plugin manifest files under `plugins/` were added or modified in this PR._")
    else:
        for pf in targets:
            try:
                _, md = audit_plugin(pf, args.base)
                sections.append(md)
                sections.append("")
            except Exception as exc:
                ok = False
                sections.append(f"### `{pf.stem}` — ❌ FAILED\n\n```\n{exc}\n```\n")

    report = "\n".join(sections).strip() + "\n"
    if args.report:
        Path(args.report).write_text(report, encoding="utf-8")
    print(report)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
