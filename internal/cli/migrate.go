package cli

import (
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"foscfg/internal/config"
	"foscfg/internal/notify"
)

func (a *App) runMigrate(args []string) int {
	fs := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		fromFlag        string
		storageDirFlag  string
		skipDevicesFlag bool
	)

	fs.StringVar(&fromFlag, "from", "", "Source foscfg directory or config.json path from the previous server")
	fs.StringVar(&storageDirFlag, "storage-dir", "", "New backup storage directory path on this server")
	fs.BoolVar(&skipDevicesFlag, "skip-devices", false, "Only restore the vault encryption key; skip device credential prompts")

	valueFlags := map[string]bool{"from": true, "storage-dir": true}
	if err := fs.Parse(normalizeFlagArgs(args, valueFlags)); err != nil {
		return 1
	}

	sourceHome := a.HomeDir
	if strings.TrimSpace(fromFlag) != "" {
		cleaned := filepath.Clean(strings.TrimSpace(fromFlag))
		info, err := os.Stat(cleaned)
		if err != nil {
			fmt.Fprintf(a.Stderr, "Error accessing --from %s: %v\n", cleaned, err)
			return 1
		}
		if info.IsDir() {
			sourceHome = cleaned
		} else {
			sourceHome = filepath.Dir(cleaned)
		}
	}

	if _, err := os.Stat(config.ConfigFilePath(sourceHome)); err != nil {
		fmt.Fprintf(a.Stderr, "Error: config.json not found at %s\n", config.ConfigFilePath(sourceHome))
		return 1
	}

	cfg, err := config.Load(sourceHome)
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error loading source config: %v\n", err)
		return 1
	}

	if strings.TrimSpace(storageDirFlag) != "" {
		absDir, absErr := filepath.Abs(strings.TrimSpace(storageDirFlag))
		if absErr != nil {
			fmt.Fprintf(a.Stderr, "Invalid --storage-dir: %v\n", absErr)
			return 1
		}
		cfg.StorageDir = absDir
	} else if sourceHome != a.HomeDir {
		candidate := filepath.Join(sourceHome, "backups")
		if _, statErr := os.Stat(candidate); statErr == nil {
			cfg.StorageDir = candidate
		}
	}

	if !cfg.Encryption.Enabled || cfg.Encryption.WrappedRecoveryKEK == "" || cfg.Encryption.RecoverySalt == "" {
		fmt.Fprintln(a.Stderr, "Error: source config does not have backup encryption and recovery metadata.")
		return 1
	}

	entered, err := a.promptSecret("Recovery passphrase: ")
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error reading recovery passphrase: %v\n", err)
		return 1
	}

	kek, err := loadVaultKEK(cfg, a.Secrets, entered)
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error: %v\n", err)
		return 1
	}

	if err := a.Secrets.SetVaultKEK(base64.StdEncoding.EncodeToString(kek)); err != nil {
		fmt.Fprintf(a.Stderr, "Error storing vault key in Windows Credential Manager: %v\n", err)
		return 1
	}

	if err := config.Save(a.HomeDir, cfg); err != nil {
		fmt.Fprintf(a.Stderr, "Error saving config to %s: %v\n", a.HomeDir, err)
		return 1
	}

	fmt.Fprintf(a.Stdout, "Restored vault encryption key to Windows Credential Manager.\n")
	fmt.Fprintf(a.Stdout, "Inventory saved to: %s\n", config.ConfigFilePath(a.HomeDir))
	fmt.Fprintf(a.Stdout, "Backup root: %s\n", cfg.StorageDir)

	if cfg.Schedule.Enabled {
		fmt.Fprintf(a.Stdout, "Note: the scheduled task %q is not migrated; run \"foscfg schedule --at %s\" on this server to recreate it.\n", cfg.Schedule.TaskName, cfg.Schedule.Time)
	}

	if skipDevicesFlag || len(cfg.Devices) == 0 {
		fmt.Fprintln(a.Stdout, "You can now run \"foscfg list\", \"foscfg history\", and \"foscfg export\".")
		return 0
	}

	if cfg.Notifications.Teams.Enabled {
		if existing, gErr := a.Secrets.GetTeamsWebhook(); gErr != nil || strings.TrimSpace(existing) == "" {
			val, pErr := a.promptSecret(fmt.Sprintf("Teams webhook URL (%s) [Enter to skip]: ", cfg.Notifications.Teams.WebhookHost))
			if pErr == nil && strings.TrimSpace(val) != "" {
				if _, vErr := notify.ValidateWebhookURL(val); vErr != nil {
					fmt.Fprintf(a.Stderr, "Warning: %v; run \"foscfg notify teams\" later.\n", vErr)
				} else if sErr := a.Secrets.SetTeamsWebhook(strings.TrimSpace(val)); sErr != nil {
					fmt.Fprintf(a.Stderr, "Warning: failed to store Teams webhook: %v\n", sErr)
				} else {
					fmt.Fprintln(a.Stdout, "Restored Microsoft Teams webhook.")
				}
			} else {
				fmt.Fprintln(a.Stdout, "Skipped Teams webhook; run \"foscfg notify teams\" later to restore alerts.")
			}
		}
	}

	restored := 0
	skipped := 0
	for _, dev := range cfg.Devices {
		if dev.AuthType == config.AuthTypeToken {
			if tok, tErr := a.Secrets.GetToken(dev.Name); tErr == nil && tok != "" {
				restored++
				continue
			}
			val, pErr := a.promptSecret(fmt.Sprintf("API token for %s (%s) [Enter to skip]: ", dev.Name, dev.BaseURL()))
			if pErr != nil || strings.TrimSpace(val) == "" {
				skipped++
				continue
			}
			if sErr := a.Secrets.SetToken(dev.Name, strings.TrimSpace(val)); sErr != nil {
				fmt.Fprintf(a.Stderr, "Warning: failed to store token for %s: %v\n", dev.Name, sErr)
				skipped++
				continue
			}
			restored++
		} else {
			if _, pass, gErr := a.Secrets.GetPassword(dev.Name); gErr == nil && pass != "" {
				restored++
				continue
			}
			val, pErr := a.promptSecret(fmt.Sprintf("Password for %s@%s (%s) [Enter to skip]: ", dev.Username, dev.Name, dev.BaseURL()))
			if pErr != nil || val == "" {
				skipped++
				continue
			}
			if sErr := a.Secrets.SetPassword(dev.Name, dev.Username, val); sErr != nil {
				fmt.Fprintf(a.Stderr, "Warning: failed to store password for %s: %v\n", dev.Name, sErr)
				skipped++
				continue
			}
			restored++
		}
	}

	fmt.Fprintf(a.Stdout, "Device credentials: %d ready, %d skipped.\n", restored, skipped)
	if skipped > 0 {
		fmt.Fprintln(a.Stdout, "Run \"foscfg setup --device <name>\" later to add skipped device credentials before backing them up.")
	}
	return 0
}
