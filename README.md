# foscfg

Local FortiOS configuration backup and history CLI for Windows (`powershell.exe`, `pwsh.exe`, and `cmd.exe`).

## Key Principles
- **Windows-native single executable (`foscfg.exe`)**: Zero runtime dependencies, clean exit codes (`0` on success, non-zero on failure).
- **Strictly read-only on FortiOS targets**: Only uses read-only monitor endpoints (`GET /api/v2/monitor/system/config/backup` and `GET /api/v2/monitor/system/status`), plus `/logincheck` and `/logout` when using session-based username/password authentication. FortiOS 7.6+ rejects `GET` on the config backup endpoint with HTTP 405, so foscfg retries that one endpoint with `POST`; it only generates and downloads the backup file and changes no device state. No other `/api/v2` endpoint is ever called with `POST`. Never pushes config changes, creates API users, reboots, or alters device state.
- **Secure credential storage**: Stores API tokens, admin passwords, your local vault encryption key, and the Microsoft Teams webhook URL in **Windows Credential Manager** (`advapi32.dll`). Secrets are never written to `config.json`.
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
# Show current configuration, storage path, encryption, schedule, and Teams alert status
.\foscfg.exe status
.\foscfg.exe status --json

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

### 6. Retention
After every backup, foscfg prunes old snapshots for that device. By default it keeps **every snapshot from the last 90 days** and, beyond that, **the newest snapshot of each month for 12 months**. Windows are counted back from the device's newest snapshot rather than from today, so backups that stop for a while never age out on their own, and the newest snapshot is always kept.

```powershell
# Show the current policy
.\foscfg.exe retention

# Change it (each value must be at least 1)
.\foscfg.exe retention --keep-daily 30 --keep-monthly 24

# Preview what the policy would delete, then apply it to every device now
.\foscfg.exe retention --dry-run
.\foscfg.exe retention --prune

# Turn automatic pruning off or back on
.\foscfg.exe retention --disable
.\foscfg.exe retention --enable
```

### 7. Rotate the Recovery Passphrase
If your recovery passphrase may have leaked, or you just want to change it, rotate it on the machine that holds the vault key:

```powershell
# Generates and prints a new passphrase (shown once)
.\foscfg.exe setup --rotate-recovery

# Or supply your own
.\foscfg.exe setup --rotate-recovery --recovery-passphrase "<new passphrase>"
```

Rotation re-wraps the existing vault key under the new passphrase, so every existing backup stays readable and nothing is re-encrypted. The old passphrase stops working against the current `config.json`. Copies of `config.json` taken before the rotation still open with the old passphrase, so delete or replace them. foscfg refuses to rotate if the vault key in Windows Credential Manager can't unlock your existing snapshots.

### 8. Schedule a Daily Backup
`schedule` registers a daily Windows Task Scheduler task that runs `foscfg backup --scheduled` as **your Windows user** (required so the task can read your secrets from Windows Credential Manager):

```powershell
# Daily at 02:00 local time, only while you are logged on
.\foscfg.exe schedule --at 02:00

# Recommended on servers: run whether or not you are logged on.
# schtasks.exe prompts for your Windows password itself; foscfg never sees or stores it.
.\foscfg.exe schedule --at 02:00 --run-logged-off

# Trigger the task immediately to test it, then check the result
.\foscfg.exe schedule --run-now
.\foscfg.exe status

# Remove the task
.\foscfg.exe schedule --remove
```

| Flag | Description |
|------|-------------|
| `--at HH:MM` | Daily run time, 24-hour local time (default `02:00`) |
| `--run-logged-off` | Run whether or not the user is logged on (stores the Windows password in Task Scheduler) |
| `--task-name NAME` | Task Scheduler task name (default `foscfg Daily Backup`) |
| `--run-now` | Start the scheduled task now |
| `--remove` | Delete the scheduled task |

The task runs missed backups as soon as the machine is available, never runs two instances at once, and is stopped after 2 hours. It passes `--home <dir>` so it uses the same data folder you configured it from. If you move `foscfg.exe`, run `schedule` again.

### 9. Microsoft Teams Failure Alerts
foscfg can post an Adaptive Card to a Teams channel whenever a backup run fails (any device failing, or the run aborting, for example if the vault key is missing). Create a webhook in Teams with **Workflows → "Post to a channel when a webhook request is received"** (legacy Incoming Webhook connector URLs also work), then:

```powershell
# Prompts securely for the webhook URL and stores it in Windows Credential Manager
.\foscfg.exe notify teams

# Send a test message
.\foscfg.exe notify teams --test

# Remove the webhook and disable alerts
.\foscfg.exe notify teams --remove

# Skip the alert for a single run
.\foscfg.exe backup --no-notify
```

### Status Reference
`status` reports the schedule and Teams alert state alongside encryption and device health:

| Schedule state | Meaning |
|----------------|---------|
| `not configured` | No scheduled task has been set up |
| `configured` | Task exists and the last run succeeded (or has not run yet) |
| `erroring` | Last scheduled backup or task run failed, or no run in the last 36 hours |
| `disabled` | Task is disabled in Task Scheduler |
| `missing` | Config says a task exists but it is not in Task Scheduler (e.g. after `migrate`) |
| `unknown` | Task Scheduler could not be queried |

| Teams alert state | Meaning |
|-------------------|---------|
| `not configured` | No webhook set |
| `configured` | Webhook set and the last alert (if any) was delivered |
| `erroring` | The last alert could not be delivered |
| `missing` | Webhook URL is not in this user's Windows Credential Manager |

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

`migrate` prompts securely for your recovery passphrase, restores the vault key into the new server's Windows Credential Manager, and optionally prompts for each device's API token/password and the Teams webhook URL so `foscfg backup` can resume immediately. Scheduled tasks are not migrated: run `foscfg schedule` on the new server.

## Local Storage Layout

By default, `foscfg` stores its configuration and encrypted backups under `%LOCALAPPDATA%\foscfg` (override with `FOSCFG_HOME` or `--storage-dir` during `setup`):

```text
%LOCALAPPDATA%\foscfg\
├── config.json                  # Devices, encryption, schedule & alert metadata, storage_dir (no secrets)
└── backups\
    └── <device>\
        ├── index.json           # Revision metadata, timestamps, SHA-256 hashes & wrapped DEKs
        └── snapshots\
            └── 2026-11-30T23-25-00Z-v7.4.13.conf.enc
```
