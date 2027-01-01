#!/usr/bin/env python3
"""Deterministic compiler for UoduodihsLab/LanPlayer-Registry.

Reads `order.json` and `plugins/*.json` and writes `registry.json` (`schemaVersion: 3`).
Use `--check` in CI to verify `registry.json` matches `plugins/*.json` byte-for-byte.
"""
from __future__ import annotations
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGINS_DIR = ROOT / "plugins"
ORDER_FILE = ROOT / "order.json"
REGISTRY_FILE = ROOT / "registry.json"

SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def load_entries() -> list[dict]:
    if not PLUGINS_DIR.is_dir():
        raise ValueError(f"Missing plugins directory: {PLUGINS_DIR}")
    order_doc = json.loads(ORDER_FILE.read_text(encoding="utf-8")) if ORDER_FILE.is_file() else {}
    preferred_order = order_doc.get("order", [])
    registry_name = order_doc.get("name", "LanPlayer Official Plugin Registry")

    entries_by_id = {}
    for p in sorted(PLUGINS_DIR.glob("*.json")):
        entry = json.loads(p.read_text(encoding="utf-8"))
        pid = str(entry.get("id") or "").strip()
        if not SAFE_ID_RE.match(pid):
            raise ValueError(f"Invalid plugin id '{pid}' in {p.name}")
        if p.stem != pid:
            raise ValueError(f"Filename '{p.name}' must match plugin id '{pid}.json'")
        if pid in entries_by_id:
            raise ValueError(f"Duplicate plugin id: {pid}")
        dl = str(entry.get("downloadUrl") or "").strip()
        if not dl.startswith("https://"):
            raise ValueError(f"Plugin '{pid}' downloadUrl must use HTTPS: {dl}")
        sha = str(entry.get("sha256") or "").strip().lower()
        if not SHA256_RE.match(sha):
            raise ValueError(f"Plugin '{pid}' must provide a valid 64-char lowercase sha256")
        entry["sha256"] = sha
        entries_by_id[pid] = entry

    ordered = []
    for pid in preferred_order:
        if pid in entries_by_id:
            ordered.append(entries_by_id.pop(pid))
    for pid in sorted(entries_by_id):
        ordered.append(entries_by_id[pid])

    return registry_name, ordered


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="Verify registry.json without modifying it")
    args = parser.parse_args()

    registry_name, ordered = load_entries()
    doc = {
        "schemaVersion": 3,
        "name": registry_name,
        "plugins": ordered,
    }
    rendered = json.dumps(doc, ensure_ascii=False, indent=2) + "\n"

    if args.check:
        if not REGISTRY_FILE.is_file():
            print("Missing registry.json — run `python3 scripts/build_registry.py`.", file=sys.stderr)
            return 1
        current = REGISTRY_FILE.read_text(encoding="utf-8")
        if current != rendered:
            print("registry.json is out of date! Run `python3 scripts/build_registry.py`.", file=sys.stderr)
            return 1
        print(f"OK: registry.json is up to date ({len(ordered)} plugins).")
        return 0

    REGISTRY_FILE.write_text(rendered, encoding="utf-8")
    print(f"Built registry.json ({len(ordered)} plugins).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
