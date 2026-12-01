package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	AuthTypeToken    = "token"
	AuthTypePassword = "password"
	ScopeGlobal      = "global"
	ScopeVDOM        = "vdom"

	DefaultKeepDaily   = 90
	DefaultKeepMonthly = 12
)

var (
	validDeviceName       = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9_-])?$`)
	reservedWindowsDevice = regexp.MustCompile(`^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|$)`)
)

type EncryptionConfig struct {
	Enabled            bool   `json:"enabled"`
	KDF                string `json:"kdf,omitempty"`
	Iterations         int    `json:"iterations,omitempty"`
	RecoverySalt       string `json:"recovery_salt,omitempty"`
	WrappedRecoveryKEK string `json:"wrapped_recovery_kek,omitempty"`
	RecoveryNonce      string `json:"recovery_nonce,omitempty"`
	InitializedAt      string `json:"initialized_at,omitempty"`
	RecoveryRotatedAt  string `json:"recovery_rotated_at,omitempty"`
}

type RetentionConfig struct {
	Disabled    bool `json:"disabled,omitempty"`
	KeepDaily   int  `json:"keep_daily,omitempty"`
	KeepMonthly int  `json:"keep_monthly,omitempty"`
}

func (r RetentionConfig) Effective() (daily, monthly int) {
	daily, monthly = r.KeepDaily, r.KeepMonthly
	if daily <= 0 {
		daily = DefaultKeepDaily
	}
	if monthly <= 0 {
		monthly = DefaultKeepMonthly
	}
	return daily, monthly
}

type ScheduleConfig struct {
	Enabled          bool   `json:"enabled"`
	TaskName         string `json:"task_name,omitempty"`
	Time             string `json:"time,omitempty"`
	RunWhenLoggedOff bool   `json:"run_when_logged_off,omitempty"`
	Command          string `json:"command,omitempty"`
	CreatedAt        string `json:"created_at,omitempty"`
	LastRunAt        string `json:"last_run_at,omitempty"`
	LastResult       string `json:"last_result,omitempty"`
	LastError        string `json:"last_error,omitempty"`
}

type TeamsConfig struct {
	Enabled        bool   `json:"enabled"`
	WebhookHost    string `json:"webhook_host,omitempty"`
	ConfiguredAt   string `json:"configured_at,omitempty"`
	LastAlertAt    string `json:"last_alert_at,omitempty"`
	LastAlertError string `json:"last_alert_error,omitempty"`
}

type NotificationsConfig struct {
	Teams TeamsConfig `json:"teams,omitzero"`
}

type AppConfig struct {
	Version       int                 `json:"version"`
	StorageDir    string              `json:"storage_dir"`
	Encryption    EncryptionConfig    `json:"encryption"`
	Retention     RetentionConfig     `json:"retention,omitzero"`
	Schedule      ScheduleConfig      `json:"schedule,omitzero"`
	Notifications NotificationsConfig `json:"notifications,omitzero"`
	Devices       []Device            `json:"devices"`
}

type Device struct {
	Name       string `json:"name"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	AuthType   string `json:"auth_type"`
	Username   string `json:"username,omitempty"`
	Insecure   bool   `json:"insecure,omitempty"`
	Scope      string `json:"scope"`
	VDOM       string `json:"vdom,omitempty"`
	Hostname   string `json:"hostname,omitempty"`
	Serial     string `json:"serial,omitempty"`
	Version    string `json:"version,omitempty"`
	LastSeenAt string `json:"last_seen_at,omitempty"`
	LastError  string `json:"last_error,omitempty"`
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
}

func ValidateDeviceName(name string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(name))
	if !validDeviceName.MatchString(norm) {
		return "", fmt.Errorf("invalid device name %q: use 1-64 characters from [a-zA-Z0-9._-], starting with alphanumeric and not ending with '.'", name)
	}
	if reservedWindowsDevice.MatchString(norm) {
		return "", fmt.Errorf("invalid device name %q: %q is a reserved Windows device name", name, strings.SplitN(norm, ".", 2)[0])
	}
	return norm, nil
}

func NormalizeHost(raw string, defaultPort int) (host string, port int, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", 0, errors.New("host cannot be empty")
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "https://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" {
		return "", 0, fmt.Errorf("invalid host %q", raw)
	}
	host = u.Hostname()
	port = defaultPort
	if p := u.Port(); p != "" {
		var parsed int
		if _, scanErr := fmt.Sscanf(p, "%d", &parsed); scanErr != nil || parsed <= 0 || parsed > 65535 {
			return "", 0, fmt.Errorf("invalid port %q", p)
		}
		port = parsed
	}
	if port <= 0 {
		port = 443
	}
	return host, port, nil
}

func (d Device) BaseURL() string {
	port := d.Port
	if port <= 0 {
		port = 443
	}
	if strings.Contains(d.Host, ":") {
		return fmt.Sprintf("https://[%s]:%d", d.Host, port)
	}
	if port == 443 {
		return fmt.Sprintf("https://%s", d.Host)
	}
	return fmt.Sprintf("https://%s:%d", d.Host, port)
}

func DefaultHomeDir() (string, error) {
	if env := strings.TrimSpace(os.Getenv("FOSCFG_HOME")); env != "" {
		return filepath.Clean(env), nil
	}
	localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	if localAppData == "" {
		cfgDir, err := os.UserConfigDir()
		if err != nil {
			return "", fmt.Errorf("resolve user config dir: %w", err)
		}
		localAppData = cfgDir
	}
	return filepath.Join(localAppData, "foscfg"), nil
}

func ConfigFilePath(homeDir string) string {
	return filepath.Join(homeDir, "config.json")
}

func Load(homeDir string) (*AppConfig, error) {
	path := ConfigFilePath(homeDir)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &AppConfig{
				Version:    1,
				StorageDir: filepath.Join(homeDir, "backups"),
				Devices:    []Device{},
			}, nil
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	var cfg AppConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if cfg.Version == 0 {
		cfg.Version = 1
	}
	if strings.TrimSpace(cfg.StorageDir) == "" {
		cfg.StorageDir = filepath.Join(homeDir, "backups")
	}
	return &cfg, nil
}

func Save(homeDir string, cfg *AppConfig) error {
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		return fmt.Errorf("create config dir %s: %w", homeDir, err)
	}
	if strings.TrimSpace(cfg.StorageDir) == "" {
		cfg.StorageDir = filepath.Join(homeDir, "backups")
	}
	sort.Slice(cfg.Devices, func(i, j int) bool {
		return cfg.Devices[i].Name < cfg.Devices[j].Name
	})

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')

	path := ConfigFilePath(homeDir)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace config %s: %w", path, err)
	}
	return nil
}

func (c *AppConfig) FindDevice(name string) (*Device, bool) {
	target := strings.ToLower(strings.TrimSpace(name))
	for i := range c.Devices {
		if strings.ToLower(c.Devices[i].Name) == target {
			return &c.Devices[i], true
		}
	}
	return nil, false
}

func (c *AppConfig) UpsertDevice(d Device) {
	now := time.Now().UTC().Format(time.RFC3339)
	d.Name = strings.ToLower(strings.TrimSpace(d.Name))
	if d.Scope == "" {
		d.Scope = ScopeGlobal
	}
	if d.Port <= 0 {
		d.Port = 443
	}
	for i := range c.Devices {
		if strings.ToLower(c.Devices[i].Name) == d.Name {
			if c.Devices[i].CreatedAt != "" {
				d.CreatedAt = c.Devices[i].CreatedAt
			} else {
				d.CreatedAt = now
			}
			if d.Hostname == "" {
				d.Hostname = c.Devices[i].Hostname
			}
			if d.Serial == "" {
				d.Serial = c.Devices[i].Serial
			}
			if d.Version == "" {
				d.Version = c.Devices[i].Version
			}
			if d.LastSeenAt == "" {
				d.LastSeenAt = c.Devices[i].LastSeenAt
			}
			d.UpdatedAt = now
			c.Devices[i] = d
			return
		}
	}
	if d.CreatedAt == "" {
		d.CreatedAt = now
	}
	d.UpdatedAt = now
	c.Devices = append(c.Devices, d)
}

func (c *AppConfig) RemoveDevice(name string) bool {
	target := strings.ToLower(strings.TrimSpace(name))
	for i := range c.Devices {
		if strings.ToLower(c.Devices[i].Name) == target {
			c.Devices = append(c.Devices[:i], c.Devices[i+1:]...)
			return true
		}
	}
	return false
}
