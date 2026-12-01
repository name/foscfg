package cli

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"foscfg/internal/config"
	"foscfg/internal/fortios"
	"foscfg/internal/secrets"
)

func (a *App) runSetup(args []string) int {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		deviceFlag     string
		hostFlag       string
		portFlag       int
		authTypeFlag   string
		tokenFlag      string
		usernameFlag   string
		passwordFlag   string
		insecureFlag   bool
		scopeFlag      string
		vdomFlag       string
		storageDirFlag         string
		verifyFlag             bool
		removeFlag             bool
		initEncryptionFlag     bool
		recoveryPassphraseFlag string
		rotateRecoveryFlag     bool
	)

	fs.StringVar(&deviceFlag, "device", "", "Device alias (e.g. fw-hq)")
	fs.StringVar(&hostFlag, "host", "", "FortiOS hostname, IP, or URL")
	fs.IntVar(&portFlag, "port", 0, "HTTPS port (default 443)")
	fs.StringVar(&authTypeFlag, "auth-type", "", "Authentication type: token or password")
	fs.StringVar(&tokenFlag, "token", "", "FortiOS REST API token (stored in Windows Credential Manager)")
	fs.StringVar(&usernameFlag, "username", "", "FortiOS admin username (for password auth)")
	fs.StringVar(&passwordFlag, "password", "", "FortiOS admin password (stored in Windows Credential Manager)")
	fs.BoolVar(&insecureFlag, "insecure", false, "Skip TLS certificate verification (for self-signed certs)")
	fs.StringVar(&scopeFlag, "scope", "", "Backup scope: global or vdom (default global)")
	fs.StringVar(&vdomFlag, "vdom", "", "VDOM name when scope=vdom")
	fs.StringVar(&storageDirFlag, "storage-dir", "", "Local directory for configuration backups")
	fs.BoolVar(&verifyFlag, "verify", false, "Test read-only connectivity to FortiOS after saving")
	fs.BoolVar(&removeFlag, "remove", false, "Remove device from inventory and delete stored credentials")
	fs.BoolVar(&initEncryptionFlag, "init-encryption", false, "Initialize backup encryption and recovery passphrase")
	fs.StringVar(&recoveryPassphraseFlag, "recovery-passphrase", "", "Custom recovery passphrase (auto-generated if omitted)")
	fs.BoolVar(&rotateRecoveryFlag, "rotate-recovery", false, "Replace the recovery passphrase (existing backups stay readable; the old passphrase stops working)")

	valueFlags := map[string]bool{
		"device": true, "host": true, "port": true, "auth-type": true,
		"token": true, "username": true, "password": true,
		"scope": true, "vdom": true, "storage-dir": true,
		"recovery-passphrase": true,
	}
	if err := fs.Parse(normalizeFlagArgs(args, valueFlags)); err != nil {
		return 1
	}

	cfg, err := config.Load(a.HomeDir)
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error loading config: %v\n", err)
		return 1
	}

	if strings.TrimSpace(storageDirFlag) != "" {
		absDir, absErr := filepath.Abs(strings.TrimSpace(storageDirFlag))
		if absErr != nil {
			fmt.Fprintf(a.Stderr, "Invalid storage-dir: %v\n", absErr)
			return 1
		}
		if (cfg.Encryption.Enabled || len(cfg.Devices) > 0) && !strings.EqualFold(filepath.Clean(absDir), filepath.Clean(cfg.StorageDir)) {
			fmt.Fprintf(a.Stderr, "Error: foscfg is already configured to use storage directory %q; cannot switch to %q (run \"foscfg status\" to inspect current configuration).\n", cfg.StorageDir, absDir)
			return 1
		}
		cfg.StorageDir = absDir
	}

	if rotateRecoveryFlag {
		if initEncryptionFlag {
			fmt.Fprintln(a.Stderr, "Error: --rotate-recovery cannot be combined with --init-encryption.")
			return 1
		}
		genPass, rotErr := rotateRecovery(cfg, a.Secrets, recoveryPassphraseFlag)
		if rotErr != nil {
			fmt.Fprintf(a.Stderr, "Error rotating recovery passphrase: %v\n", rotErr)
			return 1
		}
		if err := config.Save(a.HomeDir, cfg); err != nil {
			fmt.Fprintf(a.Stderr, "Error saving config: %v\n", err)
			return 1
		}
		fmt.Fprintln(a.Stdout, "Rotated the recovery passphrase. Existing backups remain readable; the previous passphrase no longer unlocks this config.json.")
		if genPass != "" {
			fmt.Fprintf(a.Stdout, "New recovery passphrase (save this securely, shown once):\n  %s\n", genPass)
		} else {
			fmt.Fprintln(a.Stdout, "New recovery passphrase configured.")
		}
		fmt.Fprintln(a.Stdout, "Note: older copies of config.json still open with the previous passphrase; delete or replace them.")
		if strings.TrimSpace(deviceFlag) == "" && fs.NArg() == 0 {
			return 0
		}
	}

	if initEncryptionFlag {
		if cfg.Encryption.Enabled || isEncryptionConfigured(cfg, a.Secrets) {
			fmt.Fprintf(a.Stderr, "Error: backup encryption is already initialized (storage-dir=%s).\n", cfg.StorageDir)
			return 1
		}
		genPass, encErr := initEncryption(cfg, a.Secrets, recoveryPassphraseFlag)
		if encErr != nil {
			fmt.Fprintf(a.Stderr, "Error initializing backup encryption: %v\n", encErr)
			return 1
		}
		if err := config.Save(a.HomeDir, cfg); err != nil {
			fmt.Fprintf(a.Stderr, "Error saving config: %v\n", err)
			return 1
		}
		fmt.Fprintln(a.Stdout, "Initialized per-snapshot AES-256-GCM backup encryption.")
		if genPass != "" {
			fmt.Fprintf(a.Stdout, "Recovery passphrase (save this securely, shown once):\n  %s\n", genPass)
		} else {
			fmt.Fprintln(a.Stdout, "Recovery passphrase configured.")
		}
		if strings.TrimSpace(deviceFlag) == "" && fs.NArg() == 0 {
			return 0
		}
	}

	reader := secrets.Stdin

	if strings.TrimSpace(deviceFlag) == "" && fs.NArg() > 0 {
		deviceFlag = fs.Arg(0)
	}
	if strings.TrimSpace(deviceFlag) == "" {
		deviceFlag = promptLine(a.Stdout, reader, "Device alias (e.g. fw-hq)", "")
	}

	deviceName, err := config.ValidateDeviceName(deviceFlag)
	if err != nil {
		legacy, found := cfg.FindDevice(deviceFlag)
		if !removeFlag || !found {
			fmt.Fprintf(a.Stderr, "Error: %v\n", err)
			return 1
		}
		deviceName = legacy.Name
	}

	if removeFlag {
		removed := cfg.RemoveDevice(deviceName)
		if err := a.Secrets.DeleteAll(deviceName); err != nil {
			fmt.Fprintf(a.Stderr, "Warning: could not remove all credentials for %s: %v\n", deviceName, err)
		}
		if err := config.Save(a.HomeDir, cfg); err != nil {
			fmt.Fprintf(a.Stderr, "Error saving config: %v\n", err)
			return 1
		}
		if removed {
			fmt.Fprintf(a.Stdout, "Removed device %q and its stored credentials.\n", deviceName)
		} else {
			fmt.Fprintf(a.Stdout, "Device %q was not in inventory (cleared any matching credentials).\n", deviceName)
		}
		return 0
	}

	existing, exists := cfg.FindDevice(deviceName)
	if exists {
		fmt.Fprintf(a.Stdout, "Updating existing device %q (press Enter to keep current values).\n", deviceName)
	}

	defaultHost := ""
	defaultPort := 443
	if exists {
		defaultHost = existing.Host
		if existing.Port > 0 {
			defaultPort = existing.Port
		}
	}
	rawHost := strings.TrimSpace(hostFlag)
	if rawHost == "" {
		rawHost = promptLine(a.Stdout, reader, "FortiOS host or URL", defaultHost)
	}
	host, parsedPort, err := config.NormalizeHost(rawHost, defaultPort)
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error: %v\n", err)
		return 1
	}
	port := parsedPort
	if portFlag > 0 {
		port = portFlag
	} else if hostFlag == "" {
		portStr := promptLine(a.Stdout, reader, "HTTPS port", strconv.Itoa(port))
		if p, convErr := strconv.Atoi(strings.TrimSpace(portStr)); convErr == nil && p > 0 && p <= 65535 {
			port = p
		}
	}

	defaultAuth := config.AuthTypeToken
	if exists && existing.AuthType != "" {
		defaultAuth = existing.AuthType
	}
	authType := strings.ToLower(strings.TrimSpace(authTypeFlag))
	if authType == "" {
		authType = strings.ToLower(promptLine(a.Stdout, reader, "Auth type (token/password)", defaultAuth))
	}
	if authType != config.AuthTypeToken && authType != config.AuthTypePassword {
		fmt.Fprintf(a.Stderr, "Error: invalid auth-type %q (must be 'token' or 'password')\n", authType)
		return 1
	}

	insecure := insecureFlag
	if !insecureFlag && hostFlag == "" {
		defInsecure := "n"
		if exists && existing.Insecure {
			defInsecure = "y"
		}
		ans := strings.ToLower(promptLine(a.Stdout, reader, "Skip TLS cert verification for self-signed certs? (y/n)", defInsecure))
		insecure = ans == "y" || ans == "yes"
	} else if exists && !isFlagPassed(fs, "insecure") {
		insecure = existing.Insecure
	}

	defaultScope := config.ScopeGlobal
	defaultVDOM := ""
	if exists {
		if existing.Scope != "" {
			defaultScope = existing.Scope
		}
		defaultVDOM = existing.VDOM
	}
	scope := strings.ToLower(strings.TrimSpace(scopeFlag))
	if scope == "" {
		if hostFlag == "" {
			scope = strings.ToLower(promptLine(a.Stdout, reader, "Backup scope (global/vdom)", defaultScope))
		} else {
			scope = defaultScope
		}
	}
	if scope != config.ScopeGlobal && scope != config.ScopeVDOM {
		fmt.Fprintf(a.Stderr, "Error: invalid scope %q (must be 'global' or 'vdom')\n", scope)
		return 1
	}
	vdom := strings.TrimSpace(vdomFlag)
	if scope == config.ScopeVDOM && vdom == "" {
		vdom = promptLine(a.Stdout, reader, "VDOM name", defaultVDOM)
		if vdom == "" {
			fmt.Fprintln(a.Stderr, "Error: VDOM name is required when scope=vdom")
			return 1
		}
	}

	var username string
	var secretValue string
	switch authType {
	case config.AuthTypeToken:
		secretValue = strings.TrimSpace(tokenFlag)
		if secretValue == "" {
			if exists && existing.AuthType == config.AuthTypeToken {
				prompt := "FortiOS API token (leave blank to keep existing)"
				entered, pErr := a.promptSecret(prompt + ": ")
				if pErr != nil {
					fmt.Fprintf(a.Stderr, "Error reading token: %v\n", pErr)
					return 1
				}
				secretValue = strings.TrimSpace(entered)
			} else {
				entered, pErr := a.promptSecret("FortiOS API token: ")
				if pErr != nil {
					fmt.Fprintf(a.Stderr, "Error reading token: %v\n", pErr)
					return 1
				}
				secretValue = strings.TrimSpace(entered)
			}
		}
		if secretValue != "" {
			if err := a.Secrets.SetToken(deviceName, secretValue); err != nil {
				fmt.Fprintf(a.Stderr, "Error storing token in Windows Credential Manager: %v\n", err)
				return 1
			}
			_ = a.Secrets.DeletePassword(deviceName)
		} else {
			if _, err := a.Secrets.GetToken(deviceName); err != nil {
				fmt.Fprintln(a.Stderr, "Error: API token is required.")
				return 1
			}
		}

	case config.AuthTypePassword:
		defUser := ""
		if exists {
			defUser = existing.Username
		}
		username = strings.TrimSpace(usernameFlag)
		if username == "" {
			username = promptLine(a.Stdout, reader, "FortiOS admin username", defUser)
		}
		if username == "" {
			fmt.Fprintln(a.Stderr, "Error: username is required for password auth.")
			return 1
		}
		secretValue = passwordFlag
		if secretValue == "" {
			prompt := "FortiOS admin password"
			if exists && existing.AuthType == config.AuthTypePassword {
				prompt = "FortiOS admin password (leave blank to keep existing)"
			}
			entered, pErr := a.promptSecret(prompt + ": ")
			if pErr != nil {
				fmt.Fprintf(a.Stderr, "Error reading password: %v\n", pErr)
				return 1
			}
			secretValue = entered
		}
		if secretValue != "" {
			if err := a.Secrets.SetPassword(deviceName, username, secretValue); err != nil {
				fmt.Fprintf(a.Stderr, "Error storing password in Windows Credential Manager: %v\n", err)
				return 1
			}
			_ = a.Secrets.DeleteToken(deviceName)
		} else {
			if _, _, err := a.Secrets.GetPassword(deviceName); err != nil {
				fmt.Fprintln(a.Stderr, "Error: password is required.")
				return 1
			}
		}
	}

	dev := config.Device{
		Name:     deviceName,
		Host:     host,
		Port:     port,
		AuthType: authType,
		Username: username,
		Insecure: insecure,
		Scope:    scope,
		VDOM:     vdom,
	}
	cfg.UpsertDevice(dev)

	var generatedRecovery string
	if cfg.Encryption.Enabled && !isEncryptionConfigured(cfg, a.Secrets) {
		fmt.Fprintln(a.Stderr, "Error: backup encryption is already initialized, but the vault key is missing from Windows Credential Manager for this user. Run \"foscfg migrate\" with your recovery passphrase to restore it; re-initializing would make existing backups unreadable.")
		return 1
	}
	if !cfg.Encryption.Enabled {
		genPass, encErr := initEncryption(cfg, a.Secrets, recoveryPassphraseFlag)
		if encErr != nil {
			fmt.Fprintf(a.Stderr, "Error initializing backup encryption: %v\n", encErr)
			return 1
		}
		generatedRecovery = genPass
	}

	if err := os.MkdirAll(cfg.StorageDir, 0o700); err != nil {
		fmt.Fprintf(a.Stderr, "Error creating backup storage directory %s: %v\n", cfg.StorageDir, err)
		return 1
	}
	if err := config.Save(a.HomeDir, cfg); err != nil {
		fmt.Fprintf(a.Stderr, "Error saving config: %v\n", err)
		return 1
	}

	fmt.Fprintf(a.Stdout, "Saved device %q (%s, auth=%s, scope=%s).\n", dev.Name, dev.BaseURL(), dev.AuthType, dev.Scope)
	fmt.Fprintf(a.Stdout, "Inventory: %s\n", config.ConfigFilePath(a.HomeDir))
	fmt.Fprintf(a.Stdout, "Backup root: %s\n", cfg.StorageDir)
	fmt.Fprintf(a.Stdout, "Credentials: Windows Credential Manager (%s)\n", secrets.TargetName(dev.Name, dev.AuthType))
	if generatedRecovery != "" {
		fmt.Fprintf(a.Stdout, "\nInitialized backup encryption (per-snapshot AES-256-GCM).\nRecovery passphrase (save this securely, shown once):\n  %s\n", generatedRecovery)
	}

	if verifyFlag {
		fmt.Fprintf(a.Stdout, "Verifying read-only connectivity to %s...\n", dev.BaseURL())
		st, vErr := verifyDevice(a.Stdout, dev, a.Secrets)
		if vErr != nil {
			dev.LastError = vErr.Error()
			cfg.UpsertDevice(dev)
			_ = config.Save(a.HomeDir, cfg)
			fmt.Fprintf(a.Stderr, "Verification failed: %v\n", vErr)
			return 1
		}
		if st.Hostname != "" {
			dev.Hostname = st.Hostname
		}
		if st.Serial != "" {
			dev.Serial = st.Serial
		}
		if st.Version != "" {
			dev.Version = st.Version
		}
		dev.LastSeenAt = time.Now().UTC().Format(time.RFC3339)
		dev.LastError = ""
		cfg.UpsertDevice(dev)
		if err := config.Save(a.HomeDir, cfg); err != nil {
			fmt.Fprintf(a.Stderr, "Error saving verified device metadata: %v\n", err)
			return 1
		}
	}
	return 0
}

func verifyDevice(out io.Writer, dev config.Device, store secrets.Store) (fortios.SystemStatus, error) {
	opts := fortios.Options{
		BaseURL:  dev.BaseURL(),
		AuthType: dev.AuthType,
		Insecure: dev.Insecure,
		Timeout:  15 * time.Second,
	}
	if dev.AuthType == config.AuthTypeToken {
		tok, err := store.GetToken(dev.Name)
		if err != nil {
			return fortios.SystemStatus{}, err
		}
		opts.Token = tok
	} else {
		user, pass, err := store.GetPassword(dev.Name)
		if err != nil {
			return fortios.SystemStatus{}, err
		}
		opts.Username = user
		opts.Password = pass
	}

	client, err := fortios.NewClient(opts)
	if err != nil {
		return fortios.SystemStatus{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	defer func() { _ = client.Close(context.Background()) }()

	st, err := client.FetchStatus(ctx)
	if err != nil {
		return fortios.SystemStatus{}, err
	}
	fmt.Fprintf(out, "Verified: hostname=%s serial=%s version=%s\n", st.Hostname, st.Serial, st.Version)
	return st, nil
}

func promptLine(out io.Writer, reader *bufio.Reader, label, def string) string {
	if def != "" {
		fmt.Fprintf(out, "%s [%s]: ", label, def)
	} else {
		fmt.Fprintf(out, "%s: ", label)
	}
	line, _ := reader.ReadString('\n')
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return def
	}
	return trimmed
}

func isFlagPassed(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}
