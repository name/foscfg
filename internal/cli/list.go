package cli

import (
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"

	"foscfg/internal/config"
	"foscfg/internal/storage"
)

type listEntry struct {
	Name        string `json:"name"`
	Host        string `json:"host"`
	Hostname    string `json:"hostname,omitempty"`
	Serial      string `json:"serial,omitempty"`
	Version     string `json:"version,omitempty"`
	AuthType    string `json:"auth_type"`
	Scope       string `json:"scope"`
	Snapshots   int    `json:"snapshots"`
	LastBackup  string `json:"last_backup,omitempty"`
	LastChecked string `json:"last_checked,omitempty"`
	Status      string `json:"status,omitempty"`
	LastError   string `json:"last_error,omitempty"`
	LatestHash  string `json:"latest_sha256,omitempty"`
}

func (a *App) runList(args []string) int {
	if len(args) > 0 && strings.EqualFold(strings.TrimSpace(args[0]), "export") {
		return a.runListExport(args[1:])
	}

	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		jsonOut bool
		csvOut  bool
	)
	fs.BoolVar(&jsonOut, "json", false, "Output as JSON")
	fs.BoolVar(&csvOut, "csv", false, "Output as CSV")

	if err := fs.Parse(normalizeFlagArgs(args, nil)); err != nil {
		return 1
	}

	cfg, entries, err := a.collectListEntries()
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error loading config: %v\n", err)
		return 1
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

	if csvOut {
		if err := writeEntriesCSV(a.Stdout, entries); err != nil {
			fmt.Fprintf(a.Stderr, "Error writing CSV: %v\n", err)
			return 1
		}
		return 0
	}

	if len(entries) == 0 {
		fmt.Fprintln(a.Stdout, "No devices configured. Run \"foscfg setup\" to add one.")
		return 0
	}

	tw := tabwriter.NewWriter(a.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "DEVICE\tHOST\tHOSTNAME\tSERIAL\tVERSION\tAUTH\tSCOPE\tSNAPSHOTS\tSTATUS\tLAST_BACKUP\tLATEST_SHA256")
	for _, e := range entries {
		hostname := dashIfEmpty(e.Hostname)
		serial := dashIfEmpty(e.Serial)
		version := dashIfEmpty(e.Version)
		status := dashIfEmpty(e.Status)
		lastBackup := dashIfEmpty(e.LastBackup)
		hash := "-"
		if len(e.LatestHash) >= 12 {
			hash = e.LatestHash[:12]
		} else if e.LatestHash != "" {
			hash = e.LatestHash
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n",
			e.Name, e.Host, hostname, serial, version, e.AuthType, e.Scope, e.Snapshots, status, lastBackup, hash)
	}
	_ = tw.Flush()
	fmt.Fprintf(a.Stdout, "\nBackup root: %s\n", cfg.StorageDir)
	return 0
}

func (a *App) runListExport(args []string) int {
	fs := flag.NewFlagSet("list export", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var outFlag string
	fs.StringVar(&outFlag, "out", "", "Output CSV file path, or '-' for stdout (defaults to foscfg-inventory.csv)")

	valueFlags := map[string]bool{"out": true}
	if err := fs.Parse(normalizeFlagArgs(args, valueFlags)); err != nil {
		return 1
	}

	if strings.TrimSpace(outFlag) == "" && fs.NArg() > 0 {
		outFlag = fs.Arg(0)
	}

	_, entries, err := a.collectListEntries()
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error loading config: %v\n", err)
		return 1
	}

	outPath := strings.TrimSpace(outFlag)
	if outPath == "-" {
		if err := writeEntriesCSV(a.Stdout, entries); err != nil {
			fmt.Fprintf(a.Stderr, "Error writing CSV: %v\n", err)
			return 1
		}
		return 0
	}

	if outPath == "" {
		outPath = "foscfg-inventory.csv"
	}

	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error creating %s: %v\n", outPath, err)
		return 1
	}
	writeErr := writeEntriesCSV(f, entries)
	closeErr := f.Close()
	if writeErr != nil {
		fmt.Fprintf(a.Stderr, "Error writing CSV %s: %v\n", outPath, writeErr)
		return 1
	}
	if closeErr != nil {
		fmt.Fprintf(a.Stderr, "Error closing %s: %v\n", outPath, closeErr)
		return 1
	}

	fmt.Fprintf(a.Stdout, "Exported %d device(s) to %s\n", len(entries), outPath)
	return 0
}

func (a *App) collectListEntries() (*config.AppConfig, []listEntry, error) {
	cfg, err := config.Load(a.HomeDir)
	if err != nil {
		return nil, nil, err
	}

	entries := make([]listEntry, 0, len(cfg.Devices))
	for _, dev := range cfg.Devices {
		idx, idxErr := storage.LoadIndex(cfg.StorageDir, dev.Name)
		scope := dev.Scope
		if scope == config.ScopeVDOM && dev.VDOM != "" {
			scope = "vdom:" + dev.VDOM
		}
		status := ""
		if dev.LastError != "" {
			status = "error"
		} else if dev.LastSeenAt != "" {
			status = "ok"
		}

		entry := listEntry{
			Name:      dev.Name,
			Host:      dev.BaseURL(),
			Hostname:  dev.Hostname,
			Serial:    dev.Serial,
			Version:   dev.Version,
			AuthType:  dev.AuthType,
			Scope:     scope,
			Status:    status,
			LastError: dev.LastError,
		}
		if idxErr == nil {
			entry.Snapshots = len(idx.Snapshots)
			entry.LastChecked = idx.LastCheckedAt
			if len(idx.Snapshots) > 0 {
				latest := idx.Snapshots[len(idx.Snapshots)-1]
				entry.LastBackup = latest.Timestamp
				entry.LatestHash = latest.SHA256
				if entry.Hostname == "" {
					entry.Hostname = latest.Hostname
				}
				if entry.Serial == "" {
					entry.Serial = latest.Serial
				}
				if entry.Version == "" {
					entry.Version = latest.Version
				}
			}
		}
		entries = append(entries, entry)
	}
	return cfg, entries, nil
}

func writeEntriesCSV(w io.Writer, entries []listEntry) error {
	cw := csv.NewWriter(w)
	header := []string{
		"device",
		"host",
		"hostname",
		"serial",
		"version",
		"auth_type",
		"scope",
		"snapshots",
		"last_backup",
		"last_checked",
		"status",
		"last_error",
		"latest_sha256",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, e := range entries {
		row := []string{
			e.Name,
			e.Host,
			e.Hostname,
			e.Serial,
			e.Version,
			e.AuthType,
			e.Scope,
			strconv.Itoa(e.Snapshots),
			e.LastBackup,
			e.LastChecked,
			e.Status,
			e.LastError,
			e.LatestHash,
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func dashIfEmpty(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
