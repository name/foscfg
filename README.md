# foscfg

Local FortiOS configuration backup and history CLI for Windows (`powershell.exe`, `pwsh.exe`, and `cmd.exe`).

## Key Principles
- **Windows-native single executable (`foscfg.exe`)**: Zero runtime dependencies, clean exit codes (`0` on success, non-zero on failure).
- **Strictly read-only on FortiOS targets**: Only uses read-only monitor endpoints (`GET /api/v2/monitor/system/config/backup` and `GET /api/v2/monitor/system/status`), plus `/logincheck` and `/logout` when using session-based username/password authentication. Never pushes config changes, creates API users, reboots, or alters device state.
- **Secure credential storage**: Stores API tokens and passwords in **Windows Credential Manager** (`advapi32.dll` `CredWriteW`/`CredReadW`/`CredDeleteW`) under `foscfg:<device>:<token|password>`. Secrets are never written to `config.json`.

## Build

```powershell
go build -o foscfg.exe ./cmd/foscfg
```

## Quick Start

```powershell
# Interactive setup
.\foscfg.exe setup

# Non-interactive setup with API token (prompts securely if --token is omitted)
.\foscfg.exe setup --device fw-hq --host 192.168.1.99 --auth-type token --insecure --verify

# Non-interactive setup with username/password
.\foscfg.exe setup --device fw-branch --host 10.0.0.1:8443 --auth-type password --username readonly --insecure

# Back up all devices (default when no target is specified), a single device, or multiple devices
.\foscfg.exe backup
.\foscfg.exe backup fw-hq
.\foscfg.exe backup fw-hq fw-branch
.\foscfg.exe backup --all

# List configured devices and latest backup status
.\foscfg.exe list

# View revision history and diff the latest two snapshots
.\foscfg.exe history fw-hq
.\foscfg.exe history fw-hq --diff-latest
```

## Local Storage Layout

By default, `foscfg` stores its configuration and backups under `%LOCALAPPDATA%\foscfg` (override with `FOSCFG_HOME` or `--storage-dir` during `setup`):

```text
%LOCALAPPDATA%\foscfg\
├── config.json                  # Device inventory & storage_dir (no secrets)
└── backups\
    └── <device>\
        ├── index.json           # Revision metadata, timestamps, SHA-256 hashes
        └── snapshots\
            └── 2026-11-30T23-25-00Z.conf
```
