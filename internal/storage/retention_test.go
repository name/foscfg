package storage

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"foscfg/internal/crypto"
)

func snapAt(rev int, ts time.Time) SnapshotMeta {
	return SnapshotMeta{Revision: rev, Timestamp: ts.UTC().Format(time.RFC3339), Filename: ts.UTC().Format("2006-01-02T15-04-05Z") + ".conf.enc"}
}

func revs(snaps []SnapshotMeta) map[int]bool {
	m := map[int]bool{}
	for _, s := range snaps {
		m[s.Revision] = true
	}
	return m
}

func TestSelectPrunableDailyWindowAndMonthly(t *testing.T) {
	loc := time.UTC
	newest := time.Date(2026, 12, 1, 2, 0, 0, 0, loc)
	var snaps []SnapshotMeta
	rev := 0
	for d := 730; d >= 0; d-- {
		rev++
		snaps = append(snaps, snapAt(rev, newest.AddDate(0, 0, -d)))
	}
	pruned := revs(SelectPrunable(snaps, RetentionPolicy{KeepDaily: 90, KeepMonthly: 12}, loc))

	dailyCutoff := time.Date(2026, 12, 1, 0, 0, 0, 0, loc).AddDate(0, 0, -89)
	monthlyCutoff := newest.AddDate(0, -12, 0)
	newestPerMonth := map[string]int{}
	for _, s := range snaps {
		ts, _ := time.Parse(time.RFC3339, s.Timestamp)
		newestPerMonth[ts.Format("2006-01")] = s.Revision
	}
	for _, s := range snaps {
		ts, _ := time.Parse(time.RFC3339, s.Timestamp)
		inDaily := !ts.Before(dailyCutoff)
		isMonthly := !ts.Before(monthlyCutoff) && newestPerMonth[ts.Format("2006-01")] == s.Revision
		wantKept := inDaily || isMonthly
		if wantKept == pruned[s.Revision] {
			t.Fatalf("rev %d (%s): kept=%v, want kept=%v", s.Revision, s.Timestamp, !pruned[s.Revision], wantKept)
		}
	}
	kept := len(snaps) - len(pruned)
	if kept < 90 || kept > 90+13 {
		t.Fatalf("unexpected kept count %d", kept)
	}
}

func TestSelectPrunableKeepsSameDayRevisions(t *testing.T) {
	base := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	snaps := []SnapshotMeta{snapAt(1, base), snapAt(2, base.Add(2*time.Hour)), snapAt(3, base.Add(4*time.Hour))}
	if p := SelectPrunable(snaps, RetentionPolicy{KeepDaily: 1, KeepMonthly: 1}, time.UTC); len(p) != 0 {
		t.Fatalf("expected same-day revisions to be kept, pruned %v", p)
	}
}

func TestSelectPrunableAnchorsOnNewestSnapshot(t *testing.T) {
	old := time.Date(2020, 1, 15, 2, 0, 0, 0, time.UTC)
	snaps := []SnapshotMeta{snapAt(1, old.AddDate(0, 0, -2)), snapAt(2, old.AddDate(0, 0, -1)), snapAt(3, old)}
	if p := SelectPrunable(snaps, RetentionPolicy{KeepDaily: 90, KeepMonthly: 12}, time.UTC); len(p) != 0 {
		t.Fatalf("an outage must not age out backups, pruned %v", p)
	}
}

func TestSelectPrunableKeepsUnparseableAndNewest(t *testing.T) {
	newest := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	bad := SnapshotMeta{Revision: 1, Timestamp: "garbage"}
	snaps := []SnapshotMeta{bad, snapAt(2, newest.AddDate(-5, 0, 0)), snapAt(3, newest)}
	pruned := revs(SelectPrunable(snaps, RetentionPolicy{KeepDaily: 1, KeepMonthly: 1}, time.UTC))
	if pruned[1] || pruned[3] || !pruned[2] {
		t.Fatalf("unexpected prune set %v", pruned)
	}
}

func TestPruneSnapshotsRemovesFilesAndIndexEntries(t *testing.T) {
	dir := t.TempDir()
	kek, _ := crypto.GenerateRandomBytes(crypto.KeySize)
	for i := 0; i < 3; i++ {
		if _, _, err := SaveSnapshot(dir, "fw1", []byte("#config-version=x\n"), kek, "", "", "", true); err != nil {
			t.Fatal(err)
		}
		time.Sleep(1100 * time.Millisecond)
	}
	idx, _ := LoadIndex(dir, "fw1")
	newest := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	idx.Snapshots[0].Timestamp = newest.AddDate(-3, 0, 0).Format(time.RFC3339)
	idx.Snapshots[1].Timestamp = newest.AddDate(-2, 0, 0).Format(time.RFC3339)
	idx.Snapshots[2].Timestamp = newest.Format(time.RFC3339)
	if err := saveIndex(dir, idx); err != nil {
		t.Fatal(err)
	}
	policy := RetentionPolicy{KeepDaily: 90, KeepMonthly: 12}

	dry, err := PruneSnapshots(dir, "fw1", policy, time.UTC, true)
	if err != nil || len(dry) != 2 {
		t.Fatalf("dry run: %v %v", dry, err)
	}
	if after, _ := LoadIndex(dir, "fw1"); len(after.Snapshots) != 3 {
		t.Fatal("dry run modified the index")
	}

	pruned, err := PruneSnapshots(dir, "fw1", policy, time.UTC, false)
	if err != nil || len(pruned) != 2 {
		t.Fatalf("prune: %v %v", pruned, err)
	}
	after, _ := LoadIndex(dir, "fw1")
	if len(after.Snapshots) != 1 || after.Snapshots[0].Revision != 3 {
		t.Fatalf("unexpected index after prune: %+v", after.Snapshots)
	}
	for _, s := range pruned {
		if _, err := os.Stat(filepath.Join(SnapshotsDir(dir, "fw1"), s.Filename)); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be deleted", s.Filename)
		}
	}
	if _, err := os.Stat(filepath.Join(SnapshotsDir(dir, "fw1"), after.Snapshots[0].Filename)); err != nil {
		t.Fatalf("kept snapshot file missing: %v", err)
	}
	meta, _, _ := SaveSnapshot(dir, "fw1", []byte("#config-version=y\n"), kek, "", "", "", false)
	if meta.Revision != 4 {
		t.Fatalf("expected revision numbering to continue at 4, got %d", meta.Revision)
	}
}
