package cli

import (
	"fmt"
	"io"
	"strings"

	"foscfg/internal/secrets"
)

type App struct {
	HomeDir      string
	Stdout       io.Writer
	Stderr       io.Writer
	Secrets      secrets.Store
	PromptSecret func(string) (string, error)
	Version      string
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
		return a.runSetup(rest)
	case "backup":
		return a.runBackup(rest)
	case "list":
		return a.runList(rest)
	case "history":
		return a.runHistory(rest)
	case "export", "decrypt":
		return a.runExport(rest)
	case "migrate", "recover":
		return a.runMigrate(rest)
	case "status":
		return a.runStatus(rest)
	default:
		fmt.Fprintf(a.Stderr, "Unknown command %q.\n\n", args[0])
		a.printUsage()
		return 1
	}
}

func (a *App) printUsage() {
	fmt.Fprint(a.Stdout, `foscfg - Local FortiOS configuration backup and history CLI (strictly read-only)

Usage:
  foscfg <command> [arguments] [flags]

Commands:
  setup      Add, update, or remove a FortiOS device and store credentials securely
  backup     Pull and store the latest configuration from one, multiple, or all devices
  list       Show configured devices and latest backup status
  history    Show saved configuration revisions and diffs for a device
  export     Decrypt and export a saved backup snapshot for a device (alias: decrypt)
  migrate    Restore vault key and device credentials on a new server (alias: recover)
  status     Show current configuration, backup storage path, and encryption status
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
