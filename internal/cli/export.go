package cli

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"foscfg/internal/config"
	"foscfg/internal/storage"
)

func (a *App) runExport(args []string) int {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		revFlag     int
		outFlag     string
		recoverFlag bool
	)

	fs.IntVar(&revFlag, "rev", 0, "Revision number to export (defaults to latest)")
	fs.StringVar(&outFlag, "out", "", "Output file path, or '-' for stdout (defaults to <device>-rev<N>.conf)")
	fs.BoolVar(&recoverFlag, "recover", false, "Prompt for recovery passphrase instead of using local Windows Credential Manager key")

	valueFlags := map[string]bool{"rev": true, "out": true}
	if err := fs.Parse(normalizeFlagArgs(args, valueFlags)); err != nil {
		return 1
	}

	if fs.NArg() < 1 {
		fmt.Fprintln(a.Stderr, "Usage: foscfg export <device> [--rev N] [--out <path|->] [--recover]")
		return 1
	}
	deviceName := strings.ToLower(strings.TrimSpace(fs.Arg(0)))

	cfg, err := config.Load(a.HomeDir)
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error loading config: %v\n", err)
		return 1
	}

	if _, ok := cfg.FindDevice(deviceName); !ok {
		fmt.Fprintf(a.Stderr, "Error: device %q not found in inventory.\n", deviceName)
		return 1
	}

	idx, err := storage.LoadIndex(cfg.StorageDir, deviceName)
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error loading backups for %q: %v\n", deviceName, err)
		return 1
	}
	if len(idx.Snapshots) == 0 {
		fmt.Fprintf(a.Stderr, "No backups saved yet for %q.\n", deviceName)
		return 1
	}

	targetRev := revFlag
	if targetRev <= 0 {
		targetRev = idx.Snapshots[len(idx.Snapshots)-1].Revision
	}

	var kek []byte
	if cfg.Encryption.Enabled {
		if !recoverFlag {
			kek, err = loadVaultKEK(cfg, a.Secrets, "")
		}
		if recoverFlag || err != nil {
			entered, pErr := a.promptSecret("Recovery passphrase: ")
			if pErr != nil {
				fmt.Fprintf(a.Stderr, "Error reading recovery passphrase: %v\n", pErr)
				return 1
			}
			kek, err = loadVaultKEK(cfg, a.Secrets, entered)
			if err != nil {
				fmt.Fprintf(a.Stderr, "Error: %v\n", err)
				return 1
			}
		}
	}

	meta, plaintext, err := storage.ReadSnapshotContent(cfg.StorageDir, deviceName, targetRev, kek)
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error exporting snapshot: %v\n", err)
		return 1
	}

	if strings.TrimSpace(outFlag) == "-" {
		fmt.Fprint(a.Stdout, plaintext)
		return 0
	}

	outPath := strings.TrimSpace(outFlag)
	if outPath == "" {
		if meta.Version != "" {
			outPath = fmt.Sprintf("%s-rev%d-%s.conf", deviceName, meta.Revision, meta.Version)
		} else {
			outPath = fmt.Sprintf("%s-rev%d.conf", deviceName, meta.Revision)
		}
	}
	if err := os.WriteFile(outPath, []byte(plaintext), 0o600); err != nil {
		fmt.Fprintf(a.Stderr, "Error writing %s: %v\n", outPath, err)
		return 1
	}

	verLabel := meta.Version
	if verLabel == "" {
		verLabel = "-"
	}
	fmt.Fprintf(a.Stdout, "Exported %s rev=%d ver=%s (%s) to %s\n", deviceName, meta.Revision, verLabel, meta.Timestamp, outPath)
	return 0
}
