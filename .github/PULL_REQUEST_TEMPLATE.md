## Plugin Submission / Update

- **Plugin ID**: ``
- **Version**: `v`
- **Source Repository & Release Tag**: `https://github.com/.../releases/tag/v...`
- **Execution Mode**: `jsc` / `external` / `hybrid`
- **Requested Permissions**: `none` / `storage` / `audio` / `media` / `fs` / `net` / `system`

### Maintainer Security Checklist
- [ ] `downloadUrl` points to an immutable versioned HTTPS Release asset (never `latest` or branch archive)
- [ ] `sha256` matches the downloaded `.lanplugin.zip`
- [ ] Ran `python3 scripts/build_registry.py` so `registry.json` is up to date
- [ ] Source code for this exact tag is publicly inspectable
- [ ] No obfuscated binaries, symlinks, or undocumented network calls
