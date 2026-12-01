package storage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type RetentionPolicy struct {
	KeepDaily   int
	KeepMonthly int
}

func SelectPrunable(snaps []SnapshotMeta, p RetentionPolicy, loc *time.Location) []SnapshotMeta {
	if len(snaps) == 0 {
		return nil
	}
	if loc == nil {
		loc = time.Local
	}
	newest, err := time.Parse(time.RFC3339, snaps[len(snaps)-1].Timestamp)
	if err != nil {
		return nil
	}
	anchor := newest.In(loc)
	anchorDay := time.Date(anchor.Year(), anchor.Month(), anchor.Day(), 0, 0, 0, 0, loc)
	dailyCutoff := anchorDay.AddDate(0, 0, -(p.KeepDaily - 1))
	monthlyCutoff := anchor.AddDate(0, -p.KeepMonthly, 0)

	keep := make([]bool, len(snaps))
	keep[len(snaps)-1] = true
	months := map[string]bool{}
	for i := len(snaps) - 1; i >= 0; i-- {
		ts, err := time.Parse(time.RFC3339, snaps[i].Timestamp)
		if err != nil {
			keep[i] = true
			continue
		}
		local := ts.In(loc)
		month := local.Format("2006-01")
		switch {
		case keep[i], p.KeepDaily > 0 && !local.Before(dailyCutoff):
			keep[i] = true
		case p.KeepMonthly > 0 && !local.Before(monthlyCutoff) && !months[month]:
			keep[i] = true
		}
		if keep[i] {
			months[month] = true
		}
	}
	var prune []SnapshotMeta
	for i, s := range snaps {
		if !keep[i] {
			prune = append(prune, s)
		}
	}
	return prune
}

func PruneSnapshots(storageDir, device string, p RetentionPolicy, loc *time.Location, dryRun bool) ([]SnapshotMeta, error) {
	idx, err := LoadIndex(storageDir, device)
	if err != nil {
		return nil, err
	}
	prune := SelectPrunable(idx.Snapshots, p, loc)
	if len(prune) == 0 || dryRun {
		return prune, nil
	}

	drop := make(map[int]bool, len(prune))
	for _, s := range prune {
		drop[s.Revision] = true
	}
	kept := make([]SnapshotMeta, 0, len(idx.Snapshots)-len(prune))
	for _, s := range idx.Snapshots {
		if !drop[s.Revision] {
			kept = append(kept, s)
		}
	}
	idx.Snapshots = kept
	if err := saveIndex(storageDir, idx); err != nil {
		return nil, err
	}

	var errs []error
	snapDir := SnapshotsDir(storageDir, device)
	for _, s := range prune {
		path := filepath.Join(snapDir, s.Filename)
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove %s: %w", path, err))
		}
	}
	return prune, errors.Join(errs...)
}
