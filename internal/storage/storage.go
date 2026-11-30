package storage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// SnapshotMeta records metadata for a single saved configuration snapshot.
type SnapshotMeta struct {
	Revision  int    `json:"revision"`
	Timestamp string `json:"timestamp"`
	Filename  string `json:"filename"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
	Hostname  string `json:"hostname,omitempty"`
	Serial    string `json:"serial,omitempty"`
	Version   string `json:"version,omitempty"`
}

// DeviceIndex tracks all saved configuration snapshots for one device.
type DeviceIndex struct {
	Device        string         `json:"device"`
	LastCheckedAt string         `json:"last_checked_at"`
	Snapshots     []SnapshotMeta `json:"snapshots"`
}

// DeviceDir returns the backup directory for a device.
func DeviceDir(storageDir, device string) string {
	return filepath.Join(storageDir, strings.ToLower(strings.TrimSpace(device)))
}

// SnapshotsDir returns the snapshots subdirectory for a device.
func SnapshotsDir(storageDir, device string) string {
	return filepath.Join(DeviceDir(storageDir, device), "snapshots")
}

// IndexPath returns the index.json path for a device.
func IndexPath(storageDir, device string) string {
	return filepath.Join(DeviceDir(storageDir, device), "index.json")
}

// LoadIndex reads a device's index.json, returning an empty index if none exists yet.
func LoadIndex(storageDir, device string) (*DeviceIndex, error) {
	path := IndexPath(storageDir, device)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &DeviceIndex{
				Device:    strings.ToLower(strings.TrimSpace(device)),
				Snapshots: []SnapshotMeta{},
			}, nil
		}
		return nil, fmt.Errorf("read index %s: %w", path, err)
	}
	var idx DeviceIndex
	if err := json.Unmarshal(data, &idx); err != nil {
		return nil, fmt.Errorf("parse index %s: %w", path, err)
	}
	if idx.Snapshots == nil {
		idx.Snapshots = []SnapshotMeta{}
	}
	return &idx, nil
}

func saveIndex(storageDir string, idx *DeviceIndex) error {
	dir := DeviceDir(storageDir, idx.Device)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create device dir %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal index: %w", err)
	}
	data = append(data, '\n')
	path := IndexPath(storageDir, idx.Device)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp index: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace index %s: %w", path, err)
	}
	return nil
}

// SaveSnapshot stores a configuration snapshot if its SHA-256 differs from the latest snapshot (or force is true).
// It returns the resulting SnapshotMeta, whether a new snapshot was written, and any error.
func SaveSnapshot(storageDir, device string, content []byte, hostname, serial, version string, force bool) (SnapshotMeta, bool, error) {
	idx, err := LoadIndex(storageDir, device)
	if err != nil {
		return SnapshotMeta{}, false, err
	}

	now := time.Now().UTC()
	sum := sha256.Sum256(content)
	hashHex := hex.EncodeToString(sum[:])

	idx.LastCheckedAt = now.Format(time.RFC3339)

	if !force && len(idx.Snapshots) > 0 {
		latest := idx.Snapshots[len(idx.Snapshots)-1]
		if latest.SHA256 == hashHex {
			if err := saveIndex(storageDir, idx); err != nil {
				return SnapshotMeta{}, false, err
			}
			return latest, false, nil
		}
	}

	snapDir := SnapshotsDir(storageDir, device)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		return SnapshotMeta{}, false, fmt.Errorf("create snapshots dir %s: %w", snapDir, err)
	}

	rev := 1
	if len(idx.Snapshots) > 0 {
		rev = idx.Snapshots[len(idx.Snapshots)-1].Revision + 1
	}

	filename := now.Format("2006-01-02T15-04-05Z") + ".conf"
	fullPath := filepath.Join(snapDir, filename)
	if _, statErr := os.Stat(fullPath); statErr == nil {
		filename = fmt.Sprintf("%s-r%d.conf", now.Format("2006-01-02T15-04-05Z"), rev)
		fullPath = filepath.Join(snapDir, filename)
	}

	if err := os.WriteFile(fullPath, content, 0o600); err != nil {
		return SnapshotMeta{}, false, fmt.Errorf("write snapshot %s: %w", fullPath, err)
	}

	meta := SnapshotMeta{
		Revision:  rev,
		Timestamp: now.Format(time.RFC3339),
		Filename:  filename,
		SHA256:    hashHex,
		SizeBytes: int64(len(content)),
		Hostname:  hostname,
		Serial:    serial,
		Version:   version,
	}
	idx.Snapshots = append(idx.Snapshots, meta)
	if err := saveIndex(storageDir, idx); err != nil {
		return SnapshotMeta{}, false, err
	}
	return meta, true, nil
}

// ReadSnapshotContent loads the raw text of a specific revision from disk.
func ReadSnapshotContent(storageDir, device string, rev int) (SnapshotMeta, string, error) {
	idx, err := LoadIndex(storageDir, device)
	if err != nil {
		return SnapshotMeta{}, "", err
	}
	for _, s := range idx.Snapshots {
		if s.Revision == rev {
			fullPath := filepath.Join(SnapshotsDir(storageDir, device), s.Filename)
			raw, readErr := os.ReadFile(fullPath)
			if readErr != nil {
				return SnapshotMeta{}, "", fmt.Errorf("read snapshot %s: %w", fullPath, readErr)
			}
			return s, string(raw), nil
		}
	}
	return SnapshotMeta{}, "", fmt.Errorf("revision %d not found for device %q", rev, device)
}

// DiffSnapshots returns a readable line-by-line diff between two revisions of a device's configuration.
func DiffSnapshots(storageDir, device string, revA, revB int) (string, error) {
	metaA, textA, err := ReadSnapshotContent(storageDir, device, revA)
	if err != nil {
		return "", err
	}
	metaB, textB, err := ReadSnapshotContent(storageDir, device, revB)
	if err != nil {
		return "", err
	}

	linesA := splitLines(textA)
	linesB := splitLines(textB)
	diffLines := unifiedLikeDiff(linesA, linesB, 3)

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("--- rev %d (%s, %s)\n", metaA.Revision, metaA.Timestamp, metaA.Filename))
	sb.WriteString(fmt.Sprintf("+++ rev %d (%s, %s)\n", metaB.Revision, metaB.Timestamp, metaB.Filename))
	if len(diffLines) == 0 {
		sb.WriteString("(no differences)\n")
		return sb.String(), nil
	}
	for _, l := range diffLines {
		sb.WriteString(l)
		sb.WriteByte('\n')
	}
	return sb.String(), nil
}

func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimRight(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

type diffOp struct {
	kind byte // ' ', '-', '+'
	line string
}

func unifiedLikeDiff(a, b []string, context int) []string {
	// Trim common prefix and suffix for efficiency on large FortiOS configs.
	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(a)-prefix && suffix < len(b)-prefix && a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		suffix++
	}

	midA := a[prefix : len(a)-suffix]
	midB := b[prefix : len(b)-suffix]
	if len(midA) == 0 && len(midB) == 0 {
		return nil
	}

	var ops []diffOp
	for i := 0; i < prefix; i++ {
		ops = append(ops, diffOp{' ', a[i]})
	}
	ops = append(ops, lcsDiff(midA, midB)...)
	for i := len(a) - suffix; i < len(a); i++ {
		ops = append(ops, diffOp{' ', a[i]})
	}

	// Emit only hunks with surrounding context.
	var changed []int
	for i, op := range ops {
		if op.kind != ' ' {
			changed = append(changed, i)
		}
	}
	if len(changed) == 0 {
		return nil
	}

	var out []string
	i := 0
	for i < len(changed) {
		start := changed[i] - context
		if start < 0 {
			start = 0
		}
		end := changed[i] + context
		for i+1 < len(changed) && changed[i+1]-context <= end+1 {
			i++
			end = changed[i] + context
		}
		if end >= len(ops) {
			end = len(ops) - 1
		}
		out = append(out, fmt.Sprintf("@@ lines %d..%d @@", start+1, end+1))
		for k := start; k <= end; k++ {
			out = append(out, fmt.Sprintf("%c %s", ops[k].kind, ops[k].line))
		}
		i++
	}
	return out
}

func lcsDiff(a, b []string) []diffOp {
	n, m := len(a), len(b)
	// Guard against huge quadratic DP on completely different files.
	if n*m > 4_000_000 {
		var ops []diffOp
		for _, l := range a {
			ops = append(ops, diffOp{'-', l})
		}
		for _, l := range b {
			ops = append(ops, diffOp{'+', l})
		}
		return ops
	}

	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	var ops []diffOp
	i, j := 0, 0
	for i < n && j < m {
		if a[i] == b[j] {
			ops = append(ops, diffOp{' ', a[i]})
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			ops = append(ops, diffOp{'-', a[i]})
			i++
		} else {
			ops = append(ops, diffOp{'+', b[j]})
			j++
		}
	}
	for i < n {
		ops = append(ops, diffOp{'-', a[i]})
		i++
	}
	for j < m {
		ops = append(ops, diffOp{'+', b[j]})
		j++
	}
	return ops
}
