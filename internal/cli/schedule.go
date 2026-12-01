package cli

import (
	"flag"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"foscfg/internal/config"
	"foscfg/internal/schedule"
)

func (a *App) runSchedule(args []string) int {
	fs := flag.NewFlagSet("schedule", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		atFlag           string
		taskNameFlag     string
		runLoggedOffFlag bool
		removeFlag       bool
		runNowFlag       bool
	)
	fs.StringVar(&atFlag, "at", "02:00", "Daily run time in 24-hour local time (HH:MM)")
	fs.StringVar(&taskNameFlag, "task-name", "", "Task Scheduler task name (default \""+schedule.DefaultTaskName+"\")")
	fs.BoolVar(&runLoggedOffFlag, "run-logged-off", false, "Run whether or not you are logged on (prompts for your Windows password via schtasks; foscfg does not store it)")
	fs.BoolVar(&removeFlag, "remove", false, "Delete the scheduled backup task")
	fs.BoolVar(&runNowFlag, "run-now", false, "Start the scheduled backup task immediately")

	valueFlags := map[string]bool{"at": true, "task-name": true}
	if err := fs.Parse(normalizeFlagArgs(args, valueFlags)); err != nil {
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(a.Stderr, "Error: unexpected argument %q.\n", fs.Arg(0))
		return 1
	}

	cfg, err := config.Load(a.HomeDir)
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error loading config: %v\n", err)
		return 1
	}

	switch {
	case removeFlag:
		return a.scheduleRemove(cfg)
	case runNowFlag:
		return a.scheduleRunNow(cfg)
	}

	at, err := schedule.NormalizeTime(atFlag)
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error: %v\n", err)
		return 1
	}

	taskName := strings.TrimSpace(taskNameFlag)
	if taskName == "" {
		taskName = cfg.Schedule.TaskName
	}
	if taskName == "" {
		taskName = schedule.DefaultTaskName
	}
	if taskName, err = schedule.ValidateTaskName(taskName); err != nil {
		fmt.Fprintf(a.Stderr, "Error: %v\n", err)
		return 1
	}

	if len(cfg.Devices) == 0 {
		fmt.Fprintln(a.Stderr, "Error: no devices configured. Run \"foscfg setup\" before scheduling backups.")
		return 1
	}
	if !isEncryptionConfigured(cfg, a.Secrets) {
		fmt.Fprintln(a.Stderr, "Error: backup encryption is not configured for this Windows user. Run \"foscfg setup\" (or \"foscfg migrate\") first.")
		return 1
	}

	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error locating foscfg executable: %v\n", err)
		return 1
	}
	if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil {
		exe = resolved
	}
	homeAbs, err := filepath.Abs(a.HomeDir)
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error resolving foscfg home: %v\n", err)
		return 1
	}

	u, err := user.Current()
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error resolving current Windows user: %v\n", err)
		return 1
	}

	spec := schedule.Spec{
		TaskName:         taskName,
		Time:             at,
		Executable:       exe,
		Arguments:        "--home " + schedule.QuoteArg(homeAbs) + " backup --scheduled",
		WorkingDir:       filepath.Dir(exe),
		UserID:           u.Username,
		RunWhenLoggedOff: runLoggedOffFlag,
		Description:      "Daily read-only FortiOS configuration backup by foscfg. Must run as " + u.Username + " to read Windows Credential Manager secrets.",
	}

	if runLoggedOffFlag {
		fmt.Fprintf(a.Stdout, "Task Scheduler needs the Windows password for %s so the task can run while you are logged off.\n", u.Username)
		fmt.Fprintln(a.Stdout, "schtasks.exe will prompt for it directly; foscfg does not see or store it.")
	}

	if err := a.scheduler().Install(spec); err != nil {
		fmt.Fprintf(a.Stderr, "Error creating scheduled task: %v\n", err)
		return 1
	}

	prevName := cfg.Schedule.TaskName
	if cfg.Schedule.Enabled && prevName != "" && !strings.EqualFold(prevName, taskName) {
		if dErr := a.scheduler().Delete(prevName); dErr != nil {
			fmt.Fprintf(a.Stderr, "Warning: could not remove previous task %q: %v\n", prevName, dErr)
		}
	}

	prev := cfg.Schedule
	cfg.Schedule = config.ScheduleConfig{
		Enabled:          true,
		TaskName:         taskName,
		Time:             at,
		RunWhenLoggedOff: runLoggedOffFlag,
		Command:          schedule.QuoteArg(exe) + " " + spec.Arguments,
		CreatedAt:        time.Now().UTC().Format(time.RFC3339),
		LastRunAt:        prev.LastRunAt,
		LastResult:       prev.LastResult,
		LastError:        prev.LastError,
	}
	if err := config.Save(a.HomeDir, cfg); err != nil {
		fmt.Fprintf(a.Stderr, "Error saving config: %v\n", err)
		return 1
	}

	mode := "only while you are logged on"
	if runLoggedOffFlag {
		mode = "whether or not you are logged on"
	}
	fmt.Fprintf(a.Stdout, "Scheduled daily backup at %s (local time) as task %q.\n", at, taskName)
	fmt.Fprintf(a.Stdout, "Runs as %s, %s.\n", u.Username, mode)
	fmt.Fprintf(a.Stdout, "Command: %s\n", cfg.Schedule.Command)
	if !runLoggedOffFlag {
		fmt.Fprintln(a.Stdout, "Tip: on a server, re-run with --run-logged-off so backups run without an active session.")
	}
	if !cfg.Notifications.Teams.Enabled {
		fmt.Fprintln(a.Stdout, "Tip: run \"foscfg notify teams\" to get Microsoft Teams alerts when a scheduled backup fails.")
	}
	fmt.Fprintln(a.Stdout, "Check it with \"foscfg status\" or test it now with \"foscfg schedule --run-now\".")
	return 0
}

func (a *App) scheduleRemove(cfg *config.AppConfig) int {
	name := cfg.Schedule.TaskName
	if name == "" {
		name = schedule.DefaultTaskName
	}
	info, qErr := a.scheduler().Query(name)
	if qErr == nil && !info.Exists {
		if !cfg.Schedule.Enabled {
			fmt.Fprintln(a.Stdout, "No scheduled backup is configured.")
			return 0
		}
	} else if err := a.scheduler().Delete(name); err != nil {
		fmt.Fprintf(a.Stderr, "Error removing scheduled task %q: %v\n", name, err)
		return 1
	}
	cfg.Schedule = config.ScheduleConfig{}
	if err := config.Save(a.HomeDir, cfg); err != nil {
		fmt.Fprintf(a.Stderr, "Error saving config: %v\n", err)
		return 1
	}
	fmt.Fprintf(a.Stdout, "Removed scheduled backup task %q.\n", name)
	return 0
}

func (a *App) scheduleRunNow(cfg *config.AppConfig) int {
	if !cfg.Schedule.Enabled || cfg.Schedule.TaskName == "" {
		fmt.Fprintln(a.Stderr, "Error: no scheduled backup is configured. Run \"foscfg schedule --at HH:MM\" first.")
		return 1
	}
	if err := a.scheduler().Run(cfg.Schedule.TaskName); err != nil {
		fmt.Fprintf(a.Stderr, "Error starting scheduled task: %v\n", err)
		return 1
	}
	fmt.Fprintf(a.Stdout, "Started task %q. Run \"foscfg status\" in a minute to see the result.\n", cfg.Schedule.TaskName)
	return 0
}

func recordScheduledRun(cfg *config.AppConfig, runErr string) {
	cfg.Schedule.LastRunAt = time.Now().UTC().Format(time.RFC3339)
	if runErr == "" {
		cfg.Schedule.LastResult = "success"
		cfg.Schedule.LastError = ""
	} else {
		cfg.Schedule.LastResult = "failed"
		cfg.Schedule.LastError = runErr
	}
}
