package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"foscfg/internal/config"
	"foscfg/internal/schedule"
)

const (
	stateNotConfigured = "not configured"
	stateConfigured    = "configured"
	stateErroring      = "erroring"
	stateMissing       = "missing"
	stateDisabled      = "disabled"
	stateUnknown       = "unknown"

	staleAfter = 36 * time.Hour
)

type scheduleStatus struct {
	State            string   `json:"state"`
	TaskName         string   `json:"task_name,omitempty"`
	Time             string   `json:"time,omitempty"`
	RunWhenLoggedOff bool     `json:"run_when_logged_off,omitempty"`
	TaskState        string   `json:"task_state,omitempty"`
	NextRunTime      string   `json:"next_run_time,omitempty"`
	TaskLastRunTime  string   `json:"task_last_run_time,omitempty"`
	TaskLastResult   *int64   `json:"task_last_result,omitempty"`
	TaskResultText   string   `json:"task_last_result_text,omitempty"`
	LastBackupAt     string   `json:"last_backup_at,omitempty"`
	LastBackupResult string   `json:"last_backup_result,omitempty"`
	LastBackupError  string   `json:"last_backup_error,omitempty"`
	Issues           []string `json:"issues,omitempty"`
}

type teamsStatus struct {
	State          string `json:"state"`
	WebhookHost    string `json:"webhook_host,omitempty"`
	ConfiguredAt   string `json:"configured_at,omitempty"`
	LastAlertAt    string `json:"last_alert_at,omitempty"`
	LastAlertError string `json:"last_alert_error,omitempty"`
}

type retentionStatus struct {
	Enabled     bool `json:"enabled"`
	KeepDaily   int  `json:"keep_daily"`
	KeepMonthly int  `json:"keep_monthly"`
}

type statusReport struct {
	ConfigFile          string          `json:"config_file"`
	StorageDir          string          `json:"storage_dir"`
	EncryptionEnabled   bool            `json:"encryption_enabled"`
	EncryptionKDF       string          `json:"encryption_kdf,omitempty"`
	EncryptionInitAt    string          `json:"encryption_initialized_at,omitempty"`
	RecoveryRotatedAt   string          `json:"recovery_rotated_at,omitempty"`
	Retention           retentionStatus `json:"retention"`
	VaultKeyInCredStore bool            `json:"vault_key_in_cred_store"`
	DeviceCount         int             `json:"device_count"`
	DevicesWithErrors   int             `json:"devices_with_errors"`
	Schedule            scheduleStatus  `json:"schedule"`
	TeamsWebhook        teamsStatus     `json:"teams_webhook"`
}

func (a *App) runStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var jsonOut bool
	fs.BoolVar(&jsonOut, "json", false, "Output as JSON")

	if err := fs.Parse(normalizeFlagArgs(args, nil)); err != nil {
		return 1
	}

	cfg, err := config.Load(a.HomeDir)
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error loading config: %v\n", err)
		return 1
	}

	_, kekErr := a.Secrets.GetVaultKEK()
	errDevices := 0
	for _, d := range cfg.Devices {
		if strings.TrimSpace(d.LastError) != "" {
			errDevices++
		}
	}

	rep := statusReport{
		ConfigFile:          config.ConfigFilePath(a.HomeDir),
		StorageDir:          cfg.StorageDir,
		EncryptionEnabled:   cfg.Encryption.Enabled,
		EncryptionKDF:       cfg.Encryption.KDF,
		EncryptionInitAt:    cfg.Encryption.InitializedAt,
		RecoveryRotatedAt:   cfg.Encryption.RecoveryRotatedAt,
		VaultKeyInCredStore: kekErr == nil,
		DeviceCount:         len(cfg.Devices),
		DevicesWithErrors:   errDevices,
		Schedule:            a.buildScheduleStatus(cfg, time.Now()),
		TeamsWebhook:        a.buildTeamsStatus(cfg),
	}

	daily, monthly := cfg.Retention.Effective()
	rep.Retention = retentionStatus{Enabled: !cfg.Retention.Disabled, KeepDaily: daily, KeepMonthly: monthly}

	if jsonOut {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return 0
	}

	encState := "not initialized"
	if rep.EncryptionEnabled {
		encState = fmt.Sprintf("initialized (%s, %s)", rep.EncryptionKDF, rep.EncryptionInitAt)
		if rep.RecoveryRotatedAt != "" {
			encState += fmt.Sprintf(", recovery passphrase rotated %s", rep.RecoveryRotatedAt)
		}
	}
	kekState := "missing"
	if rep.VaultKeyInCredStore {
		kekState = "present"
	}

	fmt.Fprintf(a.Stdout, "Config file:   %s\n", rep.ConfigFile)
	fmt.Fprintf(a.Stdout, "Backup root:   %s\n", rep.StorageDir)
	fmt.Fprintf(a.Stdout, "Encryption:    %s\n", encState)
	fmt.Fprintf(a.Stdout, "Vault key:     %s (Windows Credential Manager)\n", kekState)
	fmt.Fprintf(a.Stdout, "Devices:       %d configured", rep.DeviceCount)
	if rep.DevicesWithErrors > 0 {
		fmt.Fprintf(a.Stdout, " (%d with errors)", rep.DevicesWithErrors)
	}
	fmt.Fprintln(a.Stdout)
	fmt.Fprintf(a.Stdout, "Retention:     %s\n", describeRetention(cfg.Retention))
	a.printScheduleStatus(rep.Schedule)
	a.printTeamsStatus(rep.TeamsWebhook)
	return 0
}

func (a *App) buildScheduleStatus(cfg *config.AppConfig, now time.Time) scheduleStatus {
	sc := cfg.Schedule
	st := scheduleStatus{State: stateNotConfigured}
	if !sc.Enabled {
		return st
	}
	st.State = stateConfigured
	st.TaskName = sc.TaskName
	st.Time = sc.Time
	st.RunWhenLoggedOff = sc.RunWhenLoggedOff
	st.LastBackupAt = sc.LastRunAt
	st.LastBackupResult = sc.LastResult
	st.LastBackupError = sc.LastError

	info, err := a.scheduler().Query(sc.TaskName)
	switch {
	case err != nil:
		st.State = stateUnknown
		st.Issues = append(st.Issues, err.Error())
	case !info.Exists:
		st.State = stateMissing
		st.Issues = append(st.Issues, fmt.Sprintf("task %q not found in Task Scheduler; run \"foscfg schedule --at %s\" to recreate it", sc.TaskName, sc.Time))
		return st
	default:
		st.TaskState = info.State
		st.NextRunTime = info.NextRunTime
		st.TaskLastRunTime = info.LastRunTime
		code := info.LastTaskResult
		st.TaskLastResult = &code
		desc, ok := schedule.DescribeResult(code)
		st.TaskResultText = desc
		if strings.EqualFold(info.State, "Disabled") {
			st.State = stateDisabled
			st.Issues = append(st.Issues, "task is disabled in Task Scheduler")
		} else if !ok {
			st.State = stateErroring
		}
		if info.MissedRuns > 0 {
			st.Issues = append(st.Issues, fmt.Sprintf("%d missed run(s) reported by Task Scheduler", info.MissedRuns))
		}
		if exe, exErr := os.Executable(); exErr == nil && info.Execute != "" {
			if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil {
				exe = resolved
			}
			if !strings.EqualFold(filepath.Clean(info.Execute), filepath.Clean(exe)) {
				st.Issues = append(st.Issues, fmt.Sprintf("task runs %s, but this foscfg is %s; re-run \"foscfg schedule\" if the executable moved", info.Execute, exe))
			}
		}
	}

	if sc.LastResult == "failed" && st.State == stateConfigured {
		st.State = stateErroring
	}

	ref := sc.LastRunAt
	if ref == "" {
		ref = sc.CreatedAt
	}
	if t, pErr := time.Parse(time.RFC3339, ref); pErr == nil && now.Sub(t) > staleAfter && st.State != stateDisabled {
		if st.State == stateConfigured {
			st.State = stateErroring
		}
		if sc.LastRunAt == "" {
			st.Issues = append(st.Issues, fmt.Sprintf("no scheduled backup has run since the task was created (%s)", sc.CreatedAt))
		} else {
			st.Issues = append(st.Issues, fmt.Sprintf("no scheduled backup has run since %s", sc.LastRunAt))
		}
	}
	return st
}

func (a *App) buildTeamsStatus(cfg *config.AppConfig) teamsStatus {
	tc := cfg.Notifications.Teams
	if !tc.Enabled {
		return teamsStatus{State: stateNotConfigured}
	}
	st := teamsStatus{
		State:          stateConfigured,
		WebhookHost:    tc.WebhookHost,
		ConfiguredAt:   tc.ConfiguredAt,
		LastAlertAt:    tc.LastAlertAt,
		LastAlertError: tc.LastAlertError,
	}
	if url, err := a.Secrets.GetTeamsWebhook(); err != nil || strings.TrimSpace(url) == "" {
		st.State = stateMissing
	} else if tc.LastAlertError != "" {
		st.State = stateErroring
	}
	return st
}

func (a *App) printScheduleStatus(st scheduleStatus) {
	const indent = "               "
	if st.State == stateNotConfigured {
		fmt.Fprintln(a.Stdout, "Schedule:      not configured (run \"foscfg schedule --at 02:00\")")
		return
	}
	mode := "only when logged on"
	if st.RunWhenLoggedOff {
		mode = "whether logged on or not"
	}
	fmt.Fprintf(a.Stdout, "Schedule:      %s - daily at %s, task %q (%s)\n", st.State, st.Time, st.TaskName, mode)
	if st.TaskState != "" {
		next := st.NextRunTime
		if next == "" {
			next = "-"
		}
		fmt.Fprintf(a.Stdout, "%sTask state: %s, next run: %s\n", indent, st.TaskState, next)
	}
	if st.TaskLastRunTime != "" {
		fmt.Fprintf(a.Stdout, "%sLast task run: %s (%s)\n", indent, st.TaskLastRunTime, st.TaskResultText)
	} else if st.TaskResultText != "" {
		fmt.Fprintf(a.Stdout, "%sLast task run: never (%s)\n", indent, st.TaskResultText)
	}
	if st.LastBackupAt != "" {
		line := fmt.Sprintf("%sLast scheduled backup: %s %s", indent, st.LastBackupAt, st.LastBackupResult)
		if st.LastBackupError != "" {
			line += " - " + st.LastBackupError
		}
		fmt.Fprintln(a.Stdout, line)
	}
	for _, issue := range st.Issues {
		fmt.Fprintf(a.Stdout, "%s! %s\n", indent, issue)
	}
}

func (a *App) printTeamsStatus(st teamsStatus) {
	const indent = "               "
	switch st.State {
	case stateNotConfigured:
		fmt.Fprintln(a.Stdout, "Teams alerts:  not configured (run \"foscfg notify teams\")")
		return
	case stateMissing:
		fmt.Fprintf(a.Stdout, "Teams alerts:  %s - webhook URL for %s not found in Windows Credential Manager (run \"foscfg notify teams\")\n", st.State, st.WebhookHost)
		return
	}
	fmt.Fprintf(a.Stdout, "Teams alerts:  %s - %s (on backup failure)\n", st.State, st.WebhookHost)
	if st.LastAlertAt != "" {
		result := "delivered"
		if st.LastAlertError != "" {
			result = "failed - " + st.LastAlertError
		}
		fmt.Fprintf(a.Stdout, "%sLast alert: %s %s\n", indent, st.LastAlertAt, result)
	}
}
