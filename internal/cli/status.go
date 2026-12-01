package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"strings"

	"foscfg/internal/config"
)

type statusReport struct {
	ConfigFile          string `json:"config_file"`
	StorageDir          string `json:"storage_dir"`
	EncryptionEnabled   bool   `json:"encryption_enabled"`
	EncryptionKDF       string `json:"encryption_kdf,omitempty"`
	EncryptionInitAt    string `json:"encryption_initialized_at,omitempty"`
	VaultKeyInCredStore bool   `json:"vault_key_in_cred_store"`
	DeviceCount         int    `json:"device_count"`
	DevicesWithErrors   int    `json:"devices_with_errors"`
}

func (a *App) runStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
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

	_, kekErr := a.Secrets.GetVaultKEK()
	errDevices := 0
	for _, d := range cfg.Devices {
		if strings.TrimSpace(d.LastError) != "" {
			errDevices++
		}
	}

	rep := statusReport{
		ConfigFile:          config.ConfigFilePath(a.HomeDir),
		StorageDir:          cfg.StorageDir,
		EncryptionEnabled:   cfg.Encryption.Enabled,
		EncryptionKDF:       cfg.Encryption.KDF,
		EncryptionInitAt:    cfg.Encryption.InitializedAt,
		VaultKeyInCredStore: kekErr == nil,
		DeviceCount:         len(cfg.Devices),
		DevicesWithErrors:   errDevices,
	}

	if jsonOut {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return 0
	}

	encState := "not initialized"
	if rep.EncryptionEnabled {
		encState = fmt.Sprintf("initialized (%s, %s)", rep.EncryptionKDF, rep.EncryptionInitAt)
	}
	kekState := "missing"
	if rep.VaultKeyInCredStore {
		kekState = "present"
	}

	fmt.Fprintf(a.Stdout, "Config file:   %s\n", rep.ConfigFile)
	fmt.Fprintf(a.Stdout, "Backup root:   %s\n", rep.StorageDir)
	fmt.Fprintf(a.Stdout, "Encryption:    %s\n", encState)
	fmt.Fprintf(a.Stdout, "Vault key:     %s (Windows Credential Manager)\n", kekState)
	fmt.Fprintf(a.Stdout, "Devices:       %d configured", rep.DeviceCount)
	if rep.DevicesWithErrors > 0 {
		fmt.Fprintf(a.Stdout, " (%d with errors)", rep.DevicesWithErrors)
	}
	fmt.Fprintln(a.Stdout)
	return 0
}
