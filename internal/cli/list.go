package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"text/tabwriter"

	"foscfg/internal/config"
	"foscfg/internal/storage"
)

type listEntry struct {
	Name        string `json:"name"`
	Host        string `json:"host"`
	AuthType    string `json:"auth_type"`
	Scope       string `json:"scope"`
	Snapshots   int    `json:"snapshots"`
	LastBackup  string `json:"last_backup,omitempty"`
	LastChecked string `json:"last_checked,omitempty"`
	LatestHash  string `json:"latest_sha256,omitempty"`
}

func (a *App) runList(args []string) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var jsonOut bool
	fs.BoolVar(&jsonOut, "json", false, "Output as JSON")

	if err := fs.Parse(normalizeFlagArgs(args, nil)); err != nil {
		return 1
	}

	cfg, err := config.Load(a.HomeDir)
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error loading config: %v\n", err)
		return 1
	}

	entries := make([]listEntry, 0, len(cfg.Devices))
	for _, dev := range cfg.Devices {
		idx, idxErr := storage.LoadIndex(cfg.StorageDir, dev.Name)
		scope := dev.Scope
		if scope == config.ScopeVDOM && dev.VDOM != "" {
			scope = "vdom:" + dev.VDOM
		}
		entry := listEntry{
			Name:     dev.Name,
			Host:     dev.BaseURL(),
			AuthType: dev.AuthType,
			Scope:    scope,
		}
		if idxErr == nil {
			entry.Snapshots = len(idx.Snapshots)
			entry.LastChecked = idx.LastCheckedAt
			if len(idx.Snapshots) > 0 {
				latest := idx.Snapshots[len(idx.Snapshots)-1]
				entry.LastBackup = latest.Timestamp
				entry.LatestHash = latest.SHA256
			}
		}
		entries = append(entries, entry)
	}

	if jsonOut {
		payload := struct {
			StorageDir string      `json:"storage_dir"`
			Devices    []listEntry `json:"devices"`
		}{
			StorageDir: cfg.StorageDir,
			Devices:    entries,
		}
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(payload)
		return 0
	}

	if len(entries) == 0 {
		fmt.Fprintln(a.Stdout, "No devices configured. Run \"foscfg setup\" to add one.")
		return 0
	}

	tw := tabwriter.NewWriter(a.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "DEVICE\tHOST\tAUTH\tSCOPE\tSNAPSHOTS\tLAST_BACKUP\tLATEST_SHA256")
	for _, e := range entries {
		lastBackup := e.LastBackup
		if lastBackup == "" {
			lastBackup = "-"
		}
		hash := "-"
		if len(e.LatestHash) >= 12 {
			hash = e.LatestHash[:12]
		} else if e.LatestHash != "" {
			hash = e.LatestHash
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n",
			e.Name, e.Host, e.AuthType, e.Scope, e.Snapshots, lastBackup, hash)
	}
	_ = tw.Flush()
	fmt.Fprintf(a.Stdout, "\nBackup root: %s\n", cfg.StorageDir)
	return 0
}
