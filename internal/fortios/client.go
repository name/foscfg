package fortios

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"
)

// SystemStatus holds non-sensitive device metadata retrieved via read-only monitor API.
type SystemStatus struct {
	Hostname string `json:"hostname"`
	Serial   string `json:"serial"`
	Version  string `json:"version"`
}

// Client is a strictly read-only FortiOS REST API client for configuration backups.
type Client struct {
	baseURL    string
	httpClient *http.Client
	authType   string
	token      string
	username   string
	password   string
	loggedIn   bool
}

// Options configures a FortiOS client.
type Options struct {
	BaseURL  string
	AuthType string // "token" or "password"
	Token    string
	Username string
	Password string
	Insecure bool
	Timeout  time.Duration
}

// NewClient constructs a strictly read-only FortiOS client.
func NewClient(opts Options) (*Client, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 30 * time.Second
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, fmt.Errorf("create cookie jar: %w", err)
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: opts.Insecure, //nolint:gosec // explicit per-device setting for self-signed FortiGate certs
		},
	}
	return &Client{
		baseURL:  strings.TrimRight(opts.BaseURL, "/"),
		authType: opts.AuthType,
		token:    opts.Token,
		username: opts.Username,
		password: opts.Password,
		httpClient: &http.Client{
			Transport: tr,
			Jar:       jar,
			Timeout:   opts.Timeout,
		},
	}, nil
}

// Close logs out of any active username/password session.
func (c *Client) Close(ctx context.Context) error {
	if !c.loggedIn {
		return nil
	}
	c.loggedIn = false
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/logout", nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func (c *Client) ensureAuth(ctx context.Context) error {
	switch c.authType {
	case "token":
		if strings.TrimSpace(c.token) == "" {
			return errors.New("API token is empty")
		}
		return nil
	case "password":
		if c.loggedIn {
			return nil
		}
		if strings.TrimSpace(c.username) == "" || c.password == "" {
			return errors.New("username or password is empty")
		}
		form := url.Values{}
		form.Set("username", c.username)
		form.Set("secretkey", c.password)
		form.Set("ajax", "1")

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/logincheck", strings.NewReader(form.Encode()))
		if err != nil {
			return fmt.Errorf("build login request: %w", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("logincheck request failed: %w", err)
		}
		defer resp.Body.Close()
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		body := strings.TrimSpace(string(bodyBytes))

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("logincheck returned HTTP %d", resp.StatusCode)
		}

		u, _ := url.Parse(c.baseURL)
		hasSessionCookie := false
		for _, ck := range c.httpClient.Jar.Cookies(u) {
			if strings.HasPrefix(ck.Name, "APSCOOKIE") && ck.Value != "" && ck.Value != "0" {
				hasSessionCookie = true
				break
			}
		}
		// FortiOS /logincheck returns "0" on invalid credentials or "-1" on error.
		if !hasSessionCookie || body == "0" || strings.HasPrefix(body, "-1") {
			return errors.New("FortiOS authentication failed (invalid username/password or access denied)")
		}
		c.loggedIn = true
		return nil
	default:
		return fmt.Errorf("unsupported auth type %q", c.authType)
	}
}

func (c *Client) doReadOnlyGET(ctx context.Context, path string) ([]byte, int, error) {
	if err := c.ensureAuth(ctx); err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, 0, err
	}
	if c.authType == "token" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("read response: %w", err)
	}
	return data, resp.StatusCode, nil
}

// FetchStatus queries the read-only system status monitor endpoint.
func (c *Client) FetchStatus(ctx context.Context) (SystemStatus, error) {
	data, code, err := c.doReadOnlyGET(ctx, "/api/v2/monitor/system/status")
	if err != nil {
		return SystemStatus{}, err
	}
	if code == http.StatusUnauthorized || code == http.StatusForbidden {
		return SystemStatus{}, fmt.Errorf("authentication/permission denied (HTTP %d)", code)
	}
	if code < 200 || code >= 300 {
		return SystemStatus{}, fmt.Errorf("system/status returned HTTP %d", code)
	}

	var raw struct {
		Version string `json:"version"`
		Serial  string `json:"serial"`
		Results struct {
			Hostname string `json:"hostname"`
		} `json:"results"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return SystemStatus{}, fmt.Errorf("parse system/status JSON: %w", err)
	}
	return SystemStatus{
		Hostname: raw.Results.Hostname,
		Serial:   raw.Serial,
		Version:  raw.Version,
	}, nil
}

// DownloadBackup downloads the FortiOS configuration using the strictly read-only backup monitor endpoint.
func (c *Client) DownloadBackup(ctx context.Context, scope, vdom string) ([]byte, error) {
	q := url.Values{}
	if strings.EqualFold(scope, "vdom") && strings.TrimSpace(vdom) != "" {
		q.Set("scope", "vdom")
		q.Set("vdom", strings.TrimSpace(vdom))
	} else {
		q.Set("scope", "global")
	}

	path := "/api/v2/monitor/system/config/backup?" + q.Encode()
	data, code, err := c.doReadOnlyGET(ctx, path)
	if err != nil {
		return nil, err
	}
	if code == http.StatusUnauthorized || code == http.StatusForbidden {
		return nil, fmt.Errorf("backup denied (HTTP %d): verify read-only admin permissions for system config backup", code)
	}
	if code < 200 || code >= 300 {
		return nil, fmt.Errorf("config/backup returned HTTP %d", code)
	}
	if len(data) == 0 {
		return nil, errors.New("received empty configuration backup from device")
	}
	return data, nil
}
