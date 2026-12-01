package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const MaxWebhookURLLength = 1200

const (
	maxListedFailures = 20
	maxErrorLength    = 300
)

func ValidateWebhookURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("webhook URL cannot be empty")
	}
	if len(trimmed) > MaxWebhookURLLength {
		return "", fmt.Errorf("webhook URL is too long (%d characters, max %d)", len(trimmed), MaxWebhookURLLength)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid webhook URL")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", errors.New("webhook URL must use https://")
	}
	return u.Hostname(), nil
}

type DeviceFailure struct {
	Device string
	URL    string
	Error  string
}

type BackupFailure struct {
	Machine  string
	Trigger  string
	Time     time.Time
	Total    int
	Failures []DeviceFailure
	FatalErr string
	Version  string
}

type Card map[string]any

func BuildBackupFailureCard(f BackupFailure) Card {
	title := fmt.Sprintf("foscfg backup failed on %s", f.Machine)

	summary := f.FatalErr
	if summary == "" {
		summary = fmt.Sprintf("%d of %d device(s) failed to back up.", len(f.Failures), f.Total)
	}

	facts := []map[string]string{
		{"title": "Machine", "value": f.Machine},
		{"title": "Run", "value": f.Trigger},
		{"title": "Time", "value": f.Time.Format(time.RFC3339)},
	}
	if f.Version != "" {
		facts = append(facts, map[string]string{"title": "foscfg", "value": f.Version})
	}

	body := []any{
		map[string]any{"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "color": "Attention", "wrap": true},
		map[string]any{"type": "TextBlock", "text": summary, "wrap": true},
		map[string]any{"type": "FactSet", "facts": facts},
	}

	if len(f.Failures) > 0 {
		var devFacts []map[string]string
		for i, df := range f.Failures {
			if i == maxListedFailures {
				devFacts = append(devFacts, map[string]string{
					"title": "…",
					"value": fmt.Sprintf("%d more device(s) not shown", len(f.Failures)-maxListedFailures),
				})
				break
			}
			label := df.Device
			if df.URL != "" {
				label = fmt.Sprintf("%s (%s)", df.Device, df.URL)
			}
			devFacts = append(devFacts, map[string]string{"title": label, "value": truncate(df.Error, maxErrorLength)})
		}
		body = append(body,
			map[string]any{"type": "TextBlock", "text": "Failed devices", "weight": "Bolder", "spacing": "Medium"},
			map[string]any{"type": "FactSet", "facts": devFacts},
		)
	}

	return Card{
		"type": "message",
		"attachments": []any{
			map[string]any{
				"contentType": "application/vnd.microsoft.card.adaptive",
				"contentUrl":  nil,
				"content": map[string]any{
					"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
					"type":    "AdaptiveCard",
					"version": "1.4",
					"msteams": map[string]any{"width": "Full"},
					"body":    body,
				},
			},
		},
	}
}

func BuildTestCard(machine string, now time.Time) Card {
	return Card{
		"type": "message",
		"attachments": []any{
			map[string]any{
				"contentType": "application/vnd.microsoft.card.adaptive",
				"contentUrl":  nil,
				"content": map[string]any{
					"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
					"type":    "AdaptiveCard",
					"version": "1.4",
					"body": []any{
						map[string]any{"type": "TextBlock", "text": "foscfg test notification", "weight": "Bolder", "size": "Medium", "wrap": true},
						map[string]any{"type": "TextBlock", "text": fmt.Sprintf("Backup failure alerts from %s will be posted to this channel.", machine), "wrap": true},
						map[string]any{"type": "TextBlock", "text": now.Format(time.RFC3339), "isSubtle": true, "spacing": "None"},
					},
				},
			},
		},
	}
}

func Send(ctx context.Context, client *http.Client, webhookURL string, card Card) error {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	payload, err := json.Marshal(card)
	if err != nil {
		return fmt.Errorf("encode Teams card: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build Teams request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return fmt.Errorf("post to Teams webhook: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		msg := strings.TrimSpace(string(snippet))
		if msg != "" {
			return fmt.Errorf("Teams webhook returned HTTP %d: %s", resp.StatusCode, truncate(msg, 200))
		}
		return fmt.Errorf("Teams webhook returned HTTP %d", resp.StatusCode)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
