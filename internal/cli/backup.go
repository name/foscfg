package cli

import (
	"context"
	"flag"
	"fmt"
	"strings"
	"time"

	"foscfg/internal/config"
	"foscfg/internal/fortios"
	"foscfg/internal/notify"
	"foscfg/internal/storage"
)

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(val string) error {
	for _, part := range strings.Split(val, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			*m = append(*m, p)
		}
	}
	return nil
}

func (a *App) runBackup(args []string) int {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		allFlag       bool
		forceFlag     bool
		scheduledFlag bool
		noNotifyFlag  bool
		timeoutFlag   time.Duration
		deviceFlags   multiStringFlag
	)

	fs.BoolVar(&allFlag, "all", false, "Back up all configured devices")
	fs.BoolVar(&forceFlag, "force", false, "Save a new snapshot even if configuration hash is unchanged")
	fs.DurationVar(&timeoutFlag, "timeout", 30*time.Second, "Per-device HTTP request timeout")
	fs.Var(&deviceFlags, "device", "Target device name (repeatable or comma-separated)")
	fs.BoolVar(&scheduledFlag, "scheduled", false, "Mark this as a scheduled run (used by the Task Scheduler task; result is shown in \"foscfg status\")")
	fs.BoolVar(&noNotifyFlag, "no-notify", false, "Do not send a Microsoft Teams alert if this run fails")

	valueFlags := map[string]bool{"timeout": true, "device": true}
	if err := fs.Parse(normalizeFlagArgs(args, valueFlags)); err != nil {
		return 1
	}

	trigger := "manual"
	if scheduledFlag {
		trigger = "scheduled"
	}
	startedAt := time.Now()

	release, lockErr := a.acquireLock()
	if lockErr != nil {
		msg := fmt.Sprintf("Error: %v", lockErr)
		fmt.Fprintln(a.Stderr, msg)
		if cfg, err := config.Load(a.HomeDir); err == nil && !noNotifyFlag {
			a.notifyBackupFailure(cfg, notify.BackupFailure{
				Trigger:  trigger,
				Time:     startedAt,
				Total:    len(cfg.Devices),
				FatalErr: msg,
			})
		}
		return 1
	}
	defer release()

	cfg, err := config.Load(a.HomeDir)
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error loading config: %v\n", err)
		return 1
	}

	abort := func(msg string) int {
		fmt.Fprintln(a.Stderr, msg)
		if scheduledFlag {
			recordScheduledRun(cfg, msg)
		}
		if !noNotifyFlag {
			a.notifyBackupFailure(cfg, notify.BackupFailure{
				Trigger:  trigger,
				Time:     startedAt,
				Total:    len(cfg.Devices),
				FatalErr: msg,
			})
		}
		if scheduledFlag || cfg.Notifications.Teams.Enabled {
			_ = config.Save(a.HomeDir, cfg)
		}
		return 1
	}

	if len(cfg.Devices) == 0 {
		return abort("No devices configured. Run \"foscfg setup\" first.")
	}

	kek, err := loadVaultKEK(cfg, a.Secrets, "")
	if err != nil {
		return abort(fmt.Sprintf("Error: %v", err))
	}

	var targets []config.Device
	var requested []string
	requested = append(requested, deviceFlags...)
	requested = append(requested, fs.Args()...)

	if allFlag || len(requested) == 0 {
		targets = append(targets, cfg.Devices...)
	} else {
		seen := map[string]bool{}
		for _, name := range requested {
			norm := strings.ToLower(strings.TrimSpace(name))
			if norm == "" || seen[norm] {
				continue
			}
			seen[norm] = true
			dev, ok := cfg.FindDevice(norm)
			if !ok {
				return abort(fmt.Sprintf("Error: device %q not found in inventory.", name))
			}
			targets = append(targets, *dev)
		}
	}

	var retention *storage.RetentionPolicy
	if !cfg.Retention.Disabled {
		daily, monthly := cfg.Retention.Effective()
		retention = &storage.RetentionPolicy{KeepDaily: daily, KeepMonthly: monthly}
	}

	var failed []notify.DeviceFailure
	for _, dev := range targets {
		updatedDev, err := a.backupOne(dev, cfg.StorageDir, kek, forceFlag, timeoutFlag, retention)
		if err != nil {
			failed = append(failed, notify.DeviceFailure{Device: dev.Name, URL: dev.BaseURL(), Error: err.Error()})
			updatedDev.LastError = err.Error()
			fmt.Fprintf(a.Stderr, "[FAILED] %s (%s): %v\n", dev.Name, dev.BaseURL(), err)
		} else {
			updatedDev.LastError = ""
		}
		cfg.UpsertDevice(updatedDev)
	}

	summary := ""
	if len(failed) > 0 {
		summary = fmt.Sprintf("Completed with %d/%d failure(s).", len(failed), len(targets))
		fmt.Fprintln(a.Stderr, summary)
		if !noNotifyFlag {
			a.notifyBackupFailure(cfg, notify.BackupFailure{
				Trigger:  trigger,
				Time:     startedAt,
				Total:    len(targets),
				Failures: failed,
			})
		}
	}
	if scheduledFlag {
		recordScheduledRun(cfg, summary)
	}
	_ = config.Save(a.HomeDir, cfg)

	if len(failed) > 0 {
		return 1
	}
	return 0
}

func (a *App) backupOne(dev config.Device, storageDir string, kek []byte, force bool, timeout time.Duration, retention *storage.RetentionPolicy) (config.Device, error) {
	opts := fortios.Options{
		BaseURL:  dev.BaseURL(),
		AuthType: dev.AuthType,
		Insecure: dev.Insecure,
		Timeout:  timeout,
	}
	if dev.AuthType == config.AuthTypeToken {
		tok, err := a.Secrets.GetToken(dev.Name)
		if err != nil {
			return dev, fmt.Errorf("read API token from Windows Credential Manager: %w", err)
		}
		opts.Token = tok
	} else {
		user, pass, err := a.Secrets.GetPassword(dev.Name)
		if err != nil {
			return dev, fmt.Errorf("read password from Windows Credential Manager: %w", err)
		}
		opts.Username = user
		opts.Password = pass
	}

	client, err := fortios.NewClient(opts)
	if err != nil {
		return dev, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	defer func() {
		logoutCtx, logoutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer logoutCancel()
		_ = client.Close(logoutCtx)
	}()

	st, stErr := client.FetchStatus(ctx)
	if stErr == nil {
		if st.Hostname != "" {
			dev.Hostname = st.Hostname
		}
		if st.Serial != "" {
			dev.Serial = st.Serial
		}
		if st.Version != "" {
			dev.Version = st.Version
		}
	}

	rawCfg, err := client.DownloadBackup(ctx, dev.Scope, dev.VDOM)
	if err != nil {
		return dev, err
	}
	dev.LastSeenAt = time.Now().UTC().Format(time.RFC3339)

	meta, changed, err := storage.SaveSnapshot(storageDir, dev.Name, rawCfg, kek, st.Hostname, st.Serial, st.Version, force)
	if err != nil {
		return dev, err
	}

	shortHash := meta.SHA256
	if len(shortHash) > 12 {
		shortHash = shortHash[:12]
	}
	verLabel := meta.Version
	if verLabel == "" {
		verLabel = "-"
	}
	if changed {
		fmt.Fprintf(a.Stdout, "[SAVED]     %s  rev=%d  ver=%s  size=%dB  sha256=%s  file=%s\n",
			dev.Name, meta.Revision, verLabel, meta.SizeBytes, shortHash, meta.Filename)
	} else {
		fmt.Fprintf(a.Stdout, "[UNCHANGED] %s  rev=%d  ver=%s  sha256=%s (matches latest)\n",
			dev.Name, meta.Revision, verLabel, shortHash)
	}
	if retention != nil {
		pruned, pruneErr := storage.PruneSnapshots(storageDir, dev.Name, *retention, time.Local, false)
		if len(pruned) > 0 {
			fmt.Fprintf(a.Stdout, "[PRUNED]    %s  removed %d snapshot(s): %s\n", dev.Name, len(pruned), formatRevisions(pruned))
		}
		if pruneErr != nil {
			fmt.Fprintf(a.Stderr, "Warning: retention cleanup for %s failed: %v\n", dev.Name, pruneErr)
		}
	}
	return dev, nil
}
