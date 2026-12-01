# foscfg

Local FortiOS configuration backup and history CLI for Windows (`powershell.exe`, `pwsh.exe`, and `cmd.exe`).

## Key Principles
- **Windows-native single executable (`foscfg.exe`)**: Zero runtime dependencies, clean exit codes (`0` on success, non-zero on failure).
- **Strictly read-only on FortiOS targets**: Only uses read-only monitor endpoints (`GET /api/v2/monitor/system/config/backup` and `GET /api/v2/monitor/system/status`), plus `/logincheck` and `/logout` when using session-based username/password authentication. Never pushes config changes, creates API users, reboots, or alters device state.
- **Secure credential storage**: Stores API tokens, admin passwords, and your local vault encryption key in **Windows Credential Manager** (`advapi32.dll`). Secrets are never written to `config.json`.
- **Mandatory backup encryption**: Every backup is encrypted on disk with its own unique key, and backups cannot be taken until encryption and a recovery passphrase are configured.

## How Backup Encryption Works

Each backup file gets its **own random key** (so no two backups share the same key), locked behind two ways to unlock it:

```text
  FortiOS Config (.conf)
          │
          ▼  encrypted with a unique random AES-256-GCM key (DEK)
  Snapshot File (.conf.enc)
          │
          └──► Snapshot Key (DEK) is locked by your Vault Key (KEK)
                      │
                      ├──► [Day-to-day on this PC]
                      │    Vault Key (KEK) lives in Windows Credential Manager
                      │    (automatic unlock for backup, diff, and export)
                      │
                      └──► [Disaster recovery on another PC]
                           Vault Key (KEK) is also locked by your Recovery Passphrase
                           (saved in config.json, unlocked via secure prompt with --recover)
```

## Walkthrough: From Download to First Backup

### 1. Download and Build
Clone the repository and build `foscfg.exe` (requires Go 1.24+):

```powershell
git clone https://github.com/name/foscfg.git
cd foscfg
go build -o foscfg.exe ./cmd/foscfg
```

### 2. Run Initial Setup (Device + Encryption + Recovery Passphrase)
Run `setup` for your first FortiGate. On first run, `foscfg` automatically initializes backup encryption and generates a **recovery passphrase**:

```powershell
.\foscfg.exe setup
```

Or run non-interactively (you will be prompted securely for the token):

```powershell
.\foscfg.exe setup --device fw-hq --host 192.168.1.99 --auth-type token --insecure --verify
```

> **Save the recovery passphrase** printed at the end of `setup` into your password manager. It is shown only once and lets you decrypt backups on a new machine if your Windows profile is ever lost.

*(Optional: you can also initialize or rotate encryption standalone with `.\foscfg.exe setup --init-encryption` or supply your own passphrase with `--recovery-passphrase`.)*

### 3. Back Up Your FortiGates
Run `backup` on its own to back up every device in your inventory, or target specific devices:

```powershell
# Back up all configured devices
.\foscfg.exe backup

# Back up specific device(s)
.\foscfg.exe backup fw-hq
.\foscfg.exe backup fw-hq fw-branch
```

### 4. Inspect Devices, Status, History, and Diffs
```powershell
# Show current configuration, storage path, and encryption status
.\foscfg.exe status

# List all configured devices (includes hostname, serial, FortiOS version, status, and latest backup)
.\foscfg.exe list

# Export device inventory to CSV
.\foscfg.exe list export
.\foscfg.exe list export --out .\fortigates.csv

# View saved revisions for a device
.\foscfg.exe history fw-hq

# Compare the latest two encrypted snapshots
.\foscfg.exe history fw-hq --diff-latest
```

### 5. Export / Decrypt a Backup
Export any revision back to a plaintext `.conf` file for restoring into FortiOS:

```powershell
# Export the latest revision to fw-hq-rev<N>-<version>.conf
.\foscfg.exe export fw-hq

# Export a specific revision to a custom path
.\foscfg.exe export fw-hq --rev 2 --out .\fw-hq-rev2.conf

# Decrypt on a different machine (prompts securely for your recovery passphrase)
.\foscfg.exe decrypt fw-hq --rev 2 --out .\fw-hq-rev2.conf --recover
```

## Migrating to a New Server (DR / Server Move)

Because Windows Credential Manager entries stay on the old machine, migrating `foscfg` to a new server takes two steps:

1. **Copy your `foscfg` data folder** (`%LOCALAPPDATA%\foscfg`, or your custom `config.json` + backup directory) to the new server.
2. **Run `migrate`** on the new server with your **recovery passphrase**:

```powershell
# If you copied the folder directly into %LOCALAPPDATA%\foscfg on the new server:
.\foscfg.exe migrate

# Or import from a copied folder / drive path:
.\foscfg.exe migrate --from D:\old-foscfg

# Optional: only restore the vault key for decrypt/export/diff without re-entering device tokens yet:
.\foscfg.exe migrate --from D:\old-foscfg --skip-devices
```

`migrate` prompts securely for your recovery passphrase, restores the vault key into the new server's Windows Credential Manager, and optionally prompts for each device's API token/password so `foscfg backup` can resume immediately.

## Local Storage Layout

By default, `foscfg` stores its configuration and encrypted backups under `%LOCALAPPDATA%\foscfg` (override with `FOSCFG_HOME` or `--storage-dir` during `setup`):

```text
%LOCALAPPDATA%\foscfg\
├── config.json                  # Device inventory, encryption metadata & storage_dir (no secrets)
└── backups\
    └── <device>\
        ├── index.json           # Revision metadata, timestamps, SHA-256 hashes & wrapped DEKs
        └── snapshots\
            └── 2026-11-30T23-25-00Z-v7.4.13.conf.enc
```
