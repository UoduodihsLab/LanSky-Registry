# LanPlayer Official Plugin Registry

The official, security-gated plugin index for [**LanPlayer**](https://github.com/UoduodihsLab/LanPlayer) (Micro-Browser Protocol v3).

> **Zero plugin source code, zero `.zip` binaries in Git.**
> Every plugin lives in its own independent repository and publishes immutable versioned `.lanplugin.zip` artifacts via GitHub Releases. This repository holds only audited metadata (`plugins/<id>.json`) and the compiled `registry.json`.

## Anti-Poisoning Security Model

1. **Human-Only Merge Gate**: Protected `main` branch with `CODEOWNERS` (`@Uoduodihs`). No automated publishing, no auto-merge, and no tracking of mutable `latest` URLs.
2. **Pinned SHA-256**: Every entry locks an exact HTTPS release URL and its 64-character SHA-256 digest. LanPlayer verifies this digest with `CryptoKit` before installation.
3. **Automated PR Security Auditor**: Every PR runs `scripts/verify_pr.py` to download the archive, verify SHA-256, reject Zip Slip/symlinks, assert `manifest.json` parity, flag sensitive permissions (`external`/`hybrid`, `fs`/`net`/`system`), and generate a code diff against the previous release.

## Submitting or Updating a Plugin

1. Host your plugin in your own public GitHub repository and publish a versioned GitHub Release containing `<id>-<version>.lanplugin.zip`.
2. Fork this repository and add or update `plugins/<id>.json` (set `"official": false` and `"autoInstall": false`).
3. Run `python3 scripts/build_registry.py` to update `registry.json`.
4. Open a Pull Request — review the automated audit report and wait for manual maintainer approval.

## Registry Endpoint

```text
https://raw.githubusercontent.com/UoduodihsLab/LanPlayer-Registry/main/registry.json
```
