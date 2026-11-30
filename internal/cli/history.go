package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"text/tabwriter"

	"foscfg/internal/config"
	"foscfg/internal/storage"
)

func (a *App) runHistory(args []string) int {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		limitFlag      int
		diffFlag       string
		diffLatestFlag bool
		jsonOut        bool
		recoverFlag    bool
	)

	fs.IntVar(&limitFlag, "limit", 20, "Maximum number of recent revisions to show")
	fs.StringVar(&diffFlag, "diff", "", "Compare two revisions, e.g. --diff 1,2")
	fs.BoolVar(&diffLatestFlag, "diff-latest", false, "Compare the two most recent revisions")
	fs.BoolVar(&jsonOut, "json", false, "Output revision history as JSON")
	fs.BoolVar(&recoverFlag, "recover", false, "Prompt for recovery passphrase instead of using local Windows Credential Manager key")

	valueFlags := map[string]bool{"limit": true, "diff": true}
	if err := fs.Parse(normalizeFlagArgs(args, valueFlags)); err != nil {
		return 1
	}

	if fs.NArg() < 1 {
		fmt.Fprintln(a.Stderr, "Usage: foscfg history <device> [--limit N] [--diff revA,revB] [--diff-latest]")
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
		fmt.Fprintf(a.Stderr, "Error loading history for %q: %v\n", deviceName, err)
		return 1
	}

	resolveKEK := func() ([]byte, error) {
		if !recoverFlag {
			if k, kErr := loadVaultKEK(cfg, a.Secrets, ""); kErr == nil {
				return k, nil
			}
		}
		entered, pErr := a.promptSecret("Recovery passphrase: ")
		if pErr != nil {
			return nil, pErr
		}
		return loadVaultKEK(cfg, a.Secrets, entered)
	}

	if diffLatestFlag {
		if len(idx.Snapshots) < 2 {
			fmt.Fprintf(a.Stderr, "Need at least 2 snapshots for %q to diff latest.\n", deviceName)
			return 1
		}
		kek, kekErr := resolveKEK()
		if kekErr != nil {
			fmt.Fprintf(a.Stderr, "Error: %v\n", kekErr)
			return 1
		}
		n := len(idx.Snapshots)
		out, diffErr := storage.DiffSnapshots(cfg.StorageDir, deviceName, idx.Snapshots[n-2].Revision, idx.Snapshots[n-1].Revision, kek)
		if diffErr != nil {
			fmt.Fprintf(a.Stderr, "Error computing diff: %v\n", diffErr)
			return 1
		}
		fmt.Fprint(a.Stdout, out)
		return 0
	}

	if strings.TrimSpace(diffFlag) != "" {
		parts := strings.Split(strings.ReplaceAll(diffFlag, ":", ","), ",")
		if len(parts) != 2 {
			fmt.Fprintln(a.Stderr, "Invalid --diff format. Use --diff revA,revB (e.g. --diff 1,2).")
			return 1
		}
		revA, errA := strconv.Atoi(strings.TrimSpace(parts[0]))
		revB, errB := strconv.Atoi(strings.TrimSpace(parts[1]))
		if errA != nil || errB != nil {
			fmt.Fprintln(a.Stderr, "Invalid revision numbers in --diff.")
			return 1
		}
		kek, kekErr := resolveKEK()
		if kekErr != nil {
			fmt.Fprintf(a.Stderr, "Error: %v\n", kekErr)
			return 1
		}
		out, diffErr := storage.DiffSnapshots(cfg.StorageDir, deviceName, revA, revB, kek)
		if diffErr != nil {
			fmt.Fprintf(a.Stderr, "Error computing diff: %v\n", diffErr)
			return 1
		}
		fmt.Fprint(a.Stdout, out)
		return 0
	}

	if jsonOut {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(idx)
		return 0
	}

	if len(idx.Snapshots) == 0 {
		fmt.Fprintf(a.Stdout, "No backups saved yet for %q.\n", deviceName)
		return 0
	}

	snaps := idx.Snapshots
	if limitFlag > 0 && len(snaps) > limitFlag {
		snaps = snaps[len(snaps)-limitFlag:]
	}

	tw := tabwriter.NewWriter(a.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "REV\tTIMESTAMP\tSIZE\tVERSION\tSHA256\tFILE")
	for i := len(snaps) - 1; i >= 0; i-- {
		s := snaps[i]
		ver := s.Version
		if ver == "" {
			ver = "-"
		}
		hash := s.SHA256
		if len(hash) > 12 {
			hash = hash[:12]
		}
		fmt.Fprintf(tw, "%d\t%s\t%dB\t%s\t%s\t%s\n",
			s.Revision, s.Timestamp, s.SizeBytes, ver, hash, s.Filename)
	}
	_ = tw.Flush()
	return 0
}
