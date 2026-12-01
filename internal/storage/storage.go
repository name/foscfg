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

	"foscfg/internal/crypto"
)

type SnapshotMeta struct {
	Revision     int    `json:"revision"`
	Timestamp    string `json:"timestamp"`
	Filename     string `json:"filename"`
	SHA256       string `json:"sha256"`
	SizeBytes    int64  `json:"size_bytes"`
	Hostname     string `json:"hostname,omitempty"`
	Serial       string `json:"serial,omitempty"`
	Version      string `json:"version,omitempty"`
	Encrypted    bool   `json:"encrypted,omitempty"`
	WrappedDEK   string `json:"wrapped_dek,omitempty"`
	WrappedNonce string `json:"wrapped_nonce,omitempty"`
	DataNonce    string `json:"data_nonce,omitempty"`
}

type DeviceIndex struct {
	Device        string         `json:"device"`
	LastCheckedAt string         `json:"last_checked_at"`
	Snapshots     []SnapshotMeta `json:"snapshots"`
}

func DeviceDir(storageDir, device string) string {
	return filepath.Join(storageDir, strings.ToLower(strings.TrimSpace(device)))
}

func SnapshotsDir(storageDir, device string) string {
	return filepath.Join(DeviceDir(storageDir, device), "snapshots")
}

func IndexPath(storageDir, device string) string {
	return filepath.Join(DeviceDir(storageDir, device), "index.json")
}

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

func SaveSnapshot(storageDir, device string, content, kek []byte, hostname, serial, version string, force bool) (SnapshotMeta, bool, error) {
	if len(kek) != crypto.KeySize {
		return SnapshotMeta{}, false, errors.New("encryption key is required to save backups")
	}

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

	wrappedDEK, wrappedNonce, dataNonce, ciphertext, err := crypto.EncryptSnapshot(kek, content)
	if err != nil {
		return SnapshotMeta{}, false, fmt.Errorf("encrypt snapshot: %w", err)
	}

	snapDir := SnapshotsDir(storageDir, device)
	if err := os.MkdirAll(snapDir, 0o700); err != nil {
		return SnapshotMeta{}, false, fmt.Errorf("create snapshots dir %s: %w", snapDir, err)
	}

	rev := 1
	if len(idx.Snapshots) > 0 {
		rev = idx.Snapshots[len(idx.Snapshots)-1].Revision + 1
	}

	filename := now.Format("2006-01-02T15-04-05Z")
	if safeVer := sanitizeFilenamePart(version); safeVer != "" {
		filename += "-" + safeVer
	}
	fullPath := filepath.Join(snapDir, filename+".conf.enc")
	if _, statErr := os.Stat(fullPath); statErr == nil {
		filename = fmt.Sprintf("%s-r%d.conf.enc", filename, rev)
		fullPath = filepath.Join(snapDir, filename)
	} else {
		filename += ".conf.enc"
	}

	if err := os.WriteFile(fullPath, ciphertext, 0o600); err != nil {
		return SnapshotMeta{}, false, fmt.Errorf("write snapshot %s: %w", fullPath, err)
	}

	meta := SnapshotMeta{
		Revision:     rev,
		Timestamp:    now.Format(time.RFC3339),
		Filename:     filename,
		SHA256:       hashHex,
		SizeBytes:    int64(len(content)),
		Hostname:     hostname,
		Serial:       serial,
		Version:      version,
		Encrypted:    true,
		WrappedDEK:   wrappedDEK,
		WrappedNonce: wrappedNonce,
		DataNonce:    dataNonce,
	}
	idx.Snapshots = append(idx.Snapshots, meta)
	if err := saveIndex(storageDir, idx); err != nil {
		return SnapshotMeta{}, false, err
	}
	return meta, true, nil
}

func ReadSnapshotContent(storageDir, device string, rev int, kek []byte) (SnapshotMeta, string, error) {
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
			if s.Encrypted {
				if len(kek) != crypto.KeySize {
					return SnapshotMeta{}, "", errors.New("decryption key required for encrypted snapshot")
				}
				pt, decErr := crypto.DecryptSnapshot(kek, s.WrappedDEK, s.WrappedNonce, s.DataNonce, raw)
				if decErr != nil {
					return SnapshotMeta{}, "", decErr
				}
				return s, string(pt), nil
			}
			return s, string(raw), nil
		}
	}
	return SnapshotMeta{}, "", fmt.Errorf("revision %d not found for device %q", rev, device)
}

func DiffSnapshots(storageDir, device string, revA, revB int, kek []byte) (string, error) {
	metaA, textA, err := ReadSnapshotContent(storageDir, device, revA, kek)
	if err != nil {
		return "", err
	}
	metaB, textB, err := ReadSnapshotContent(storageDir, device, revB, kek)
	if err != nil {
		return "", err
	}

	linesA := splitLines(textA)
	linesB := splitLines(textB)
	diffLines := unifiedLikeDiff(linesA, linesB, 3)

	var sb strings.Builder
	verA := metaA.Version
	if verA == "" {
		verA = "-"
	}
	verB := metaB.Version
	if verB == "" {
		verB = "-"
	}
	sb.WriteString(fmt.Sprintf("--- rev %d (%s, %s, %s)\n", metaA.Revision, metaA.Timestamp, verA, metaA.Filename))
	sb.WriteString(fmt.Sprintf("+++ rev %d (%s, %s, %s)\n", metaB.Revision, metaB.Timestamp, verB, metaB.Filename))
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

func sanitizeFilenamePart(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range trimmed {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), ".-_")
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
	kind byte
	line string
}

func unifiedLikeDiff(a, b []string, context int) []string {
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
