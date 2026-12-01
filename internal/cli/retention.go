package cli

import (
	"flag"
	"fmt"
	"strconv"
	"strings"
	"time"

	"foscfg/internal/config"
	"foscfg/internal/storage"
)

func (a *App) runRetention(args []string) int {
	fs := flag.NewFlagSet("retention", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		keepDailyFlag   int
		keepMonthlyFlag int
		disableFlag     bool
		enableFlag      bool
		pruneFlag       bool
		dryRunFlag      bool
	)
	fs.IntVar(&keepDailyFlag, "keep-daily", 0, fmt.Sprintf("Keep every snapshot from the last N days, counted back from the newest snapshot (default %d)", config.DefaultKeepDaily))
	fs.IntVar(&keepMonthlyFlag, "keep-monthly", 0, fmt.Sprintf("Beyond the daily window, keep the newest snapshot of each month going back N months (default %d)", config.DefaultKeepMonthly))
	fs.BoolVar(&disableFlag, "disable", false, "Turn off automatic pruning after backups")
	fs.BoolVar(&enableFlag, "enable", false, "Turn automatic pruning back on")
	fs.BoolVar(&pruneFlag, "prune", false, "Apply the retention policy to every device now")
	fs.BoolVar(&dryRunFlag, "dry-run", false, "Show which snapshots the policy would remove without deleting anything")

	if err := fs.Parse(normalizeFlagArgs(args, map[string]bool{"keep-daily": true, "keep-monthly": true})); err != nil {
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(a.Stderr, "Error: unexpected argument %q.\n", fs.Arg(0))
		return 1
	}
	if disableFlag && enableFlag {
		fmt.Fprintln(a.Stderr, "Error: --disable and --enable cannot be combined.")
		return 1
	}
	setDaily := isFlagPassed(fs, "keep-daily")
	setMonthly := isFlagPassed(fs, "keep-monthly")
	if (setDaily && keepDailyFlag < 1) || (setMonthly && keepMonthlyFlag < 1) {
		fmt.Fprintln(a.Stderr, "Error: --keep-daily and --keep-monthly must be at least 1.")
		return 1
	}
	changing := setDaily || setMonthly || disableFlag || enableFlag
	if changing || (pruneFlag && !dryRunFlag) {
		release, err := a.acquireLock()
		if err != nil {
			fmt.Fprintf(a.Stderr, "Error: %v\n", err)
			return 1
		}
		defer release()
	}

	cfg, err := config.Load(a.HomeDir)
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error loading config: %v\n", err)
		return 1
	}

	if changing {
		if setDaily {
			cfg.Retention.KeepDaily = keepDailyFlag
		}
		if setMonthly {
			cfg.Retention.KeepMonthly = keepMonthlyFlag
		}
		if disableFlag {
			cfg.Retention.Disabled = true
		}
		if enableFlag {
			cfg.Retention.Disabled = false
		}
		if err := config.Save(a.HomeDir, cfg); err != nil {
			fmt.Fprintf(a.Stderr, "Error saving config: %v\n", err)
			return 1
		}
	}

	daily, monthly := cfg.Retention.Effective()
	fmt.Fprintf(a.Stdout, "Retention: %s\n", describeRetention(cfg.Retention))

	if !pruneFlag && !dryRunFlag {
		return 0
	}
	if cfg.Retention.Disabled && !dryRunFlag {
		fmt.Fprintln(a.Stderr, "Error: retention is disabled; run \"foscfg retention --enable\" first or use --dry-run.")
		return 1
	}

	policy := storage.RetentionPolicy{KeepDaily: daily, KeepMonthly: monthly}
	failed := false
	total := 0
	for _, dev := range cfg.Devices {
		pruned, pErr := storage.PruneSnapshots(cfg.StorageDir, dev.Name, policy, time.Local, dryRunFlag)
		total += len(pruned)
		switch {
		case len(pruned) > 0 && dryRunFlag:
			fmt.Fprintf(a.Stdout, "[WOULD PRUNE] %s  %d snapshot(s): %s\n", dev.Name, len(pruned), formatRevisions(pruned))
		case len(pruned) > 0:
			fmt.Fprintf(a.Stdout, "[PRUNED]      %s  removed %d snapshot(s): %s\n", dev.Name, len(pruned), formatRevisions(pruned))
		}
		if pErr != nil {
			failed = true
			fmt.Fprintf(a.Stderr, "Error pruning %s: %v\n", dev.Name, pErr)
		}
	}
	verb := "Removed"
	if dryRunFlag {
		verb = "Would remove"
	}
	fmt.Fprintf(a.Stdout, "%s %d snapshot(s) across %d device(s).\n", verb, total, len(cfg.Devices))
	if failed {
		return 1
	}
	return 0
}

func describeRetention(r config.RetentionConfig) string {
	daily, monthly := r.Effective()
	state := "enabled"
	if r.Disabled {
		state = "disabled"
	}
	return fmt.Sprintf("%s - keep every snapshot from the last %d days, then the newest per month for %d months (newest snapshot is always kept)", state, daily, monthly)
}

func formatRevisions(snaps []storage.SnapshotMeta) string {
	parts := make([]string, 0, len(snaps))
	for _, s := range snaps {
		parts = append(parts, "rev "+strconv.Itoa(s.Revision))
	}
	return strings.Join(parts, ", ")
}
