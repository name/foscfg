package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestValidateWebhookURL(t *testing.T) {
	host, err := ValidateWebhookURL(" https://prod-01.westus.logic.azure.com:443/workflows/x/triggers/manual/paths/invoke?sig=abc ")
	if err != nil || host != "prod-01.westus.logic.azure.com" {
		t.Fatalf("got %q, %v", host, err)
	}
	for _, bad := range []string{"", "http://x.example.com/hook", "not a url", "https://", "https://x/" + strings.Repeat("a", MaxWebhookURLLength)} {
		if _, err := ValidateWebhookURL(bad); err == nil {
			t.Errorf("ValidateWebhookURL(%q) should fail", bad)
		}
	}
}

func TestBuildBackupFailureCard(t *testing.T) {
	var failures []DeviceFailure
	for i := 0; i < 25; i++ {
		failures = append(failures, DeviceFailure{Device: fmt.Sprintf("fw-%02d", i), URL: "https://10.0.0.1", Error: strings.Repeat("x", 500)})
	}
	card := BuildBackupFailureCard(BackupFailure{
		Machine: "BACKUP01", Trigger: "scheduled", Time: time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC),
		Total: 30, Failures: failures, Version: "0.5.0",
	})
	raw, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{
		`"type":"message"`, `"contentType":"application/vnd.microsoft.card.adaptive"`, `"type":"AdaptiveCard"`,
		"foscfg backup failed on BACKUP01", "25 of 30 device(s) failed", "fw-19 (https://10.0.0.1)", "5 more device(s) not shown", "0.5.0",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("card missing %q", want)
		}
	}
	if strings.Contains(s, "fw-20") {
		t.Error("card should list at most 20 devices")
	}
	if strings.Contains(s, strings.Repeat("x", 301)) {
		t.Error("device errors should be truncated")
	}

	fatal, _ := json.Marshal(BuildBackupFailureCard(BackupFailure{Machine: "M", Trigger: "manual", FatalErr: "vault key missing"}))
	if !strings.Contains(string(fatal), "vault key missing") {
		t.Errorf("fatal card missing error: %s", fatal)
	}
}

func TestSend(t *testing.T) {
	var got map[string]any
	status := http.StatusAccepted
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		if status >= 400 {
			http.Error(w, "Workflow is disabled", status)
			return
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()

	url := srv.URL + "/invoke?sig=TOPSECRET"
	if err := Send(context.Background(), srv.Client(), url, BuildTestCard("M", time.Now())); err != nil {
		t.Fatal(err)
	}
	if got["type"] != "message" {
		t.Fatalf("unexpected payload: %v", got)
	}

	status = http.StatusBadRequest
	err := Send(context.Background(), srv.Client(), url, BuildTestCard("M", time.Now()))
	if err == nil || !strings.Contains(err.Error(), "HTTP 400") || !strings.Contains(err.Error(), "Workflow is disabled") {
		t.Fatalf("expected HTTP 400 error, got %v", err)
	}

	srv.Close()
	err = Send(context.Background(), srv.Client(), url, BuildTestCard("M", time.Now()))
	if err == nil || strings.Contains(err.Error(), "TOPSECRET") {
		t.Fatalf("transport error should not include the webhook URL: %v", err)
	}
}
