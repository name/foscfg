package cli

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"foscfg/internal/lock"
	"foscfg/internal/schedule"
	"foscfg/internal/secrets"
)

type App struct {
	HomeDir      string
	Stdout       io.Writer
	Stderr       io.Writer
	Secrets      secrets.Store
	PromptSecret func(string) (string, error)
	Version      string

	Scheduler  schedule.Scheduler
	HTTPClient *http.Client
	LockWait   time.Duration
}

const defaultLockWait = 5 * time.Minute

func (a *App) acquireLock() (func(), error) {
	wait := a.LockWait
	if wait <= 0 {
		wait = defaultLockWait
	}
	return lock.Acquire(a.HomeDir, wait, func() {
		fmt.Fprintln(a.Stderr, "Waiting for another foscfg command to finish...")
	})
}

func (a *App) runLocked(run func([]string) int, args []string) int {
	release, err := a.acquireLock()
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error: %v\n", err)
		return 1
	}
	defer release()
	return run(args)
}

func (a *App) scheduler() schedule.Scheduler {
	if a.Scheduler != nil {
		return a.Scheduler
	}
	return &schedule.Schtasks{Stdin: os.Stdin, Stdout: a.Stdout, Stderr: a.Stderr}
}

func (a *App) httpClient() *http.Client {
	if a.HTTPClient != nil {
		return a.HTTPClient
	}
	return &http.Client{Timeout: 15 * time.Second}
}

func (a *App) promptSecret(prompt string) (string, error) {
	if a.PromptSecret != nil {
		return a.PromptSecret(prompt)
	}
	return secrets.ReadSecretPrompt(prompt)
}

func (a *App) Run(args []string) int {
	if len(args) == 0 {
		a.printUsage()
		return 1
	}

	for len(args) > 0 {
		if strings.HasPrefix(args[0], "--home=") {
			a.HomeDir = filepath.Clean(strings.TrimPrefix(args[0], "--home="))
			args = args[1:]
			continue
		}
		if args[0] == "--home" {
			if len(args) < 2 || strings.TrimSpace(args[1]) == "" {
				fmt.Fprintln(a.Stderr, "Error: --home requires a directory.")
				return 1
			}
			a.HomeDir = filepath.Clean(args[1])
			args = args[2:]
			continue
		}
		break
	}
	if len(args) == 0 {
		a.printUsage()
		return 1
	}

	cmd := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]

	switch cmd {
	case "help", "-h", "--help":
		a.printUsage()
		return 0
	case "version", "--version", "-v":
		fmt.Fprintf(a.Stdout, "foscfg %s\n", a.Version)
		return 0
	case "setup":
		return a.runLocked(a.runSetup, rest)
	case "backup":
		return a.runBackup(rest)
	case "list":
		return a.runList(rest)
	case "history":
		return a.runHistory(rest)
	case "export", "decrypt":
		return a.runExport(rest)
	case "migrate", "recover":
		return a.runLocked(a.runMigrate, rest)
	case "status":
		return a.runStatus(rest)
	case "retention":
		return a.runRetention(rest)
	case "schedule":
		return a.runLocked(a.runSchedule, rest)
	case "notify":
		return a.runLocked(a.runNotify, rest)
	default:
		fmt.Fprintf(a.Stderr, "Unknown command %q.\n\n", args[0])
		a.printUsage()
		return 1
	}
}

func (a *App) printUsage() {
	fmt.Fprint(a.Stdout, `foscfg - Local FortiOS configuration backup and history CLI (strictly read-only)

Usage:
  foscfg [--home <dir>] <command> [arguments] [flags]

Commands:
  setup      Add, update, or remove a FortiOS device and store credentials securely
  backup     Pull and store the latest configuration from one, multiple, or all devices
  list       Show configured devices and latest backup status
  history    Show saved configuration revisions and diffs for a device
  export     Decrypt and export a saved backup snapshot for a device (alias: decrypt)
  migrate    Restore vault key and device credentials on a new server (alias: recover)
  retention  Show or change how many daily and monthly snapshots are kept, or prune now
  schedule   Create, run, or remove a daily backup task in Windows Task Scheduler
  notify     Configure Microsoft Teams webhook alerts for backup failures
  status     Show configuration, encryption, schedule, and alert status
  version    Print foscfg version
  help       Show this help message

Examples:
  foscfg setup
  foscfg setup --device fw-hq --host 192.168.1.99 --auth-type token --insecure --verify
  foscfg backup
  foscfg backup fw-hq
  foscfg backup --all
  foscfg list
  foscfg history fw-hq --diff-latest
  foscfg export fw-hq --rev 2 --out fw-hq.conf
  foscfg retention --keep-daily 90 --keep-monthly 12
  foscfg setup --rotate-recovery
  foscfg schedule --at 02:00 --run-logged-off
  foscfg notify teams --test

Run "foscfg <command> --help" for command-specific flags.
`)
}

func normalizeFlagArgs(args []string, valueFlags map[string]bool) []string {
	var flags []string
	var pos []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			flags = append(flags, arg)
			name := strings.TrimLeft(arg, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, arg)
	}
	return append(flags, pos...)
}
