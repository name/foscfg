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
)

var validDeviceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// AppConfig stores global CLI settings and the non-secret device inventory.
type AppConfig struct {
	Version    int      `json:"version"`
	StorageDir string   `json:"storage_dir"`
	Devices    []Device `json:"devices"`
}

// Device describes a FortiOS target without storing any secrets.
type Device struct {
	Name      string `json:"name"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	AuthType  string `json:"auth_type"`
	Username  string `json:"username,omitempty"`
	Insecure  bool   `json:"insecure,omitempty"`
	Scope     string `json:"scope"`
	VDOM      string `json:"vdom,omitempty"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

// ValidateDeviceName ensures a device alias is safe for Windows paths and Credential Manager targets.
func ValidateDeviceName(name string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(name))
	if !validDeviceName.MatchString(norm) {
		return "", fmt.Errorf("invalid device name %q: use 1-64 characters from [a-zA-Z0-9._-], starting with alphanumeric", name)
	}
	return norm, nil
}

// NormalizeHost parses a host or URL into a clean host and optional port.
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

// BaseURL returns the HTTPS base URL for the FortiOS target.
func (d Device) BaseURL() string {
	port := d.Port
	if port <= 0 {
		port = 443
	}
	if strings.Contains(d.Host, ":") {
		// IPv6 address
		return fmt.Sprintf("https://[%s]:%d", d.Host, port)
	}
	if port == 443 {
		return fmt.Sprintf("https://%s", d.Host)
	}
	return fmt.Sprintf("https://%s:%d", d.Host, port)
}

// DefaultHomeDir returns %LOCALAPPDATA%\foscfg (or FOSCFG_HOME if set).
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

// ConfigFilePath returns the full path to config.json inside homeDir.
func ConfigFilePath(homeDir string) string {
	return filepath.Join(homeDir, "config.json")
}

// Load reads config.json from homeDir, returning a default config if it does not exist yet.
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

// Save atomically writes config.json to homeDir.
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

// FindDevice looks up a device by name (case-insensitive).
func (c *AppConfig) FindDevice(name string) (*Device, bool) {
	target := strings.ToLower(strings.TrimSpace(name))
	for i := range c.Devices {
		if strings.ToLower(c.Devices[i].Name) == target {
			return &c.Devices[i], true
		}
	}
	return nil, false
}

// UpsertDevice adds a new device or updates an existing device cleanly without duplicates.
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

// RemoveDevice removes a device by name and returns true if it existed.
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
