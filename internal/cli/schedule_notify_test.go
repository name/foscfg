package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"foscfg/internal/config"
	"foscfg/internal/schedule"
)

type fakeScheduler struct {
	mu         sync.Mutex
	tasks      map[string]schedule.Spec
	runs       []string
	state      string
	lastResult int64
	queryErr   error
}

func newFakeScheduler() *fakeScheduler {
	return &fakeScheduler{tasks: map[string]schedule.Spec{}, state: "Ready", lastResult: 0x41303}
}

func (f *fakeScheduler) Install(spec schedule.Spec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := schedule.BuildTaskXML(spec, time.Now()); err != nil {
		return err
	}
	f.tasks[spec.TaskName] = spec
	return nil
}

func (f *fakeScheduler) Query(name string) (schedule.TaskInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.queryErr != nil {
		return schedule.TaskInfo{}, f.queryErr
	}
	spec, ok := f.tasks[name]
	if !ok {
		return schedule.TaskInfo{Exists: false}, nil
	}
	return schedule.TaskInfo{
		Exists:         true,
		State:          f.state,
		NextRunTime:    "2026-12-02 " + spec.Time + ":00",
		LastTaskResult: f.lastResult,
		Execute:        spec.Executable,
		Arguments:      spec.Arguments,
	}, nil
}

func (f *fakeScheduler) Delete(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.tasks[name]; !ok {
		return errors.New("task not found")
	}
	delete(f.tasks, name)
	return nil
}

func (f *fakeScheduler) Run(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runs = append(f.runs, name)
	return nil
}

func TestScheduleAndTeamsNotifications(t *testing.T) {
	var (
		mu       sync.Mutex
		posts    []string
		teamsErr bool
	)
	teams := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		posts = append(posts, string(body))
		if teamsErr {
			http.Error(w, "flow disabled", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer teams.Close()
	webhookURL := teams.URL + "/workflows/abc/triggers/manual/paths/invoke?sig=SECRET-SIG"

	homeDir := t.TempDir()
	store := newMemSecrets()
	sched := newFakeScheduler()
	promptValue := webhookURL

	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		app := &App{
			HomeDir:      homeDir,
			Stdout:       &out,
			Stderr:       &errBuf,
			Secrets:      store,
			PromptSecret: func(string) (string, error) { return promptValue, nil },
			Version:      "test",
			Scheduler:    sched,
			HTTPClient:   teams.Client(),
		}
		return app.Run(args), out.String(), errBuf.String()
	}
	postCount := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(posts)
	}
	lastPost := func() string {
		mu.Lock()
		defer mu.Unlock()
		return posts[len(posts)-1]
	}

	code, out, errOut := run("status")
	if code != 0 || !strings.Contains(out, "Schedule:      not configured") || !strings.Contains(out, "Teams alerts:  not configured") {
		t.Fatalf("unexpected initial status (%d):\n%s\n%s", code, out, errOut)
	}

	if code, _, errOut = run("schedule"); code == 0 || !strings.Contains(errOut, "no devices configured") {
		t.Fatalf("expected schedule without devices to fail, got %d: %s", code, errOut)
	}

	code, out, errOut = run("setup", "--device", "fw-down", "--host", "127.0.0.1", "--port", "1", "--auth-type", "token", "--token", "tok", "--insecure")
	if code != 0 {
		t.Fatalf("setup failed (%d): %s\n%s", code, out, errOut)
	}

	if code, _, errOut = run("notify", "teams", "--url", "http://example.com/hook"); code == 0 || !strings.Contains(errOut, "https://") {
		t.Fatalf("expected non-https webhook to be rejected, got %d: %s", code, errOut)
	}
	if code, _, errOut = run("notify", "slack"); code == 0 || !strings.Contains(errOut, "unknown notification channel") {
		t.Fatalf("expected unknown channel error, got %d: %s", code, errOut)
	}

	code, out, errOut = run("notify", "teams")
	if code != 0 || !strings.Contains(out, "Saved Microsoft Teams webhook (127.0.0.1)") {
		t.Fatalf("notify teams failed (%d): %s\n%s", code, out, errOut)
	}
	rawCfg, _ := os.ReadFile(config.ConfigFilePath(homeDir))
	if strings.Contains(string(rawCfg), "SECRET-SIG") {
		t.Fatal("webhook URL (with signature) leaked into config.json")
	}
	if got, _ := store.GetTeamsWebhook(); got != webhookURL {
		t.Fatalf("webhook not stored in secret store, got %q", got)
	}

	code, out, errOut = run("notify", "teams", "--test")
	if code != 0 || !strings.Contains(out, "Sent test message") || postCount() != 1 || !strings.Contains(lastPost(), "foscfg test notification") {
		t.Fatalf("notify --test failed (%d, posts=%d): %s\n%s", code, postCount(), out, errOut)
	}
	if !strings.Contains(lastPost(), "application/vnd.microsoft.card.adaptive") {
		t.Fatalf("expected Adaptive Card payload, got: %s", lastPost())
	}

	if code, _, errOut = run("schedule", "--at", "25:00"); code == 0 || !strings.Contains(errOut, "invalid time") {
		t.Fatalf("expected invalid time error, got %d: %s", code, errOut)
	}
	code, out, errOut = run("schedule", "--at", "2:30")
	if code != 0 || !strings.Contains(out, "Scheduled daily backup at 02:30") {
		t.Fatalf("schedule failed (%d): %s\n%s", code, out, errOut)
	}
	spec, ok := sched.tasks[schedule.DefaultTaskName]
	if !ok {
		t.Fatalf("expected task %q to be installed, got %v", schedule.DefaultTaskName, sched.tasks)
	}
	if spec.Time != "02:30" || !strings.Contains(spec.Arguments, "backup --scheduled") || !strings.Contains(spec.Arguments, "--home") || spec.RunWhenLoggedOff {
		t.Fatalf("unexpected task spec: %+v", spec)
	}

	code, out, _ = run("status")
	if code != 0 || !strings.Contains(out, `Schedule:      configured - daily at 02:30, task "foscfg Daily Backup" (only when logged on)`) ||
		!strings.Contains(out, "next run: 2026-12-02 02:30:00") || !strings.Contains(out, "Teams alerts:  configured - 127.0.0.1") {
		t.Fatalf("unexpected status after schedule/notify:\n%s", out)
	}

	if code, _, _ = run("schedule", "--run-now"); code != 0 || len(sched.runs) != 1 {
		t.Fatalf("schedule --run-now failed (%d), runs=%v", code, sched.runs)
	}

	before := postCount()
	code, _, errOut = run("--home", homeDir, "backup", "--scheduled")
	if code == 0 {
		t.Fatal("expected backup of unreachable device to fail")
	}
	if postCount() != before+1 || !strings.Contains(errOut, "[ALERT] Sent backup failure notification") {
		t.Fatalf("expected one Teams alert, posts=%d: %s", postCount()-before, errOut)
	}
	alert := lastPost()
	if !strings.Contains(alert, "foscfg backup failed on") || !strings.Contains(alert, "fw-down") || !strings.Contains(alert, "scheduled") || !strings.Contains(alert, "1 of 1 device(s) failed") {
		t.Fatalf("unexpected alert card: %s", alert)
	}

	sched.lastResult = 1
	code, out, _ = run("status")
	if code != 0 || !strings.Contains(out, "Schedule:      erroring") || !strings.Contains(out, "Last scheduled backup:") ||
		!strings.Contains(out, "failed - Completed with 1/1 failure(s).") || !strings.Contains(out, "exit code 1") {
		t.Fatalf("expected erroring schedule in status:\n%s", out)
	}
	if !strings.Contains(out, "Teams alerts:  configured") || !strings.Contains(out, "delivered") {
		t.Fatalf("expected delivered Teams alert in status:\n%s", out)
	}

	before = postCount()
	if code, _, _ = run("backup", "--no-notify"); code == 0 || postCount() != before {
		t.Fatalf("expected --no-notify to suppress alert (code=%d, posts=%d)", code, postCount()-before)
	}

	mu.Lock()
	teamsErr = true
	mu.Unlock()
	code, _, errOut = run("backup")
	if code == 0 || !strings.Contains(errOut, "could not send Teams alert") || !strings.Contains(errOut, "HTTP 500") {
		t.Fatalf("expected Teams delivery warning, got %d: %s", code, errOut)
	}
	if strings.Contains(errOut, "SECRET-SIG") {
		t.Fatal("webhook signature leaked into error output")
	}
	code, out, _ = run("status", "--json")
	var rep statusReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil || code != 0 {
		t.Fatalf("status --json failed (%d): %v\n%s", code, err, out)
	}
	if rep.TeamsWebhook.State != stateErroring || !strings.Contains(rep.TeamsWebhook.LastAlertError, "HTTP 500") {
		t.Fatalf("expected erroring Teams status, got %+v", rep.TeamsWebhook)
	}
	if rep.Schedule.State != stateErroring || rep.Schedule.TaskLastResult == nil || *rep.Schedule.TaskLastResult != 1 {
		t.Fatalf("expected erroring schedule in JSON, got %+v", rep.Schedule)
	}
	mu.Lock()
	teamsErr = false
	mu.Unlock()

	savedKEK, _ := store.GetVaultKEK()
	_ = store.DeleteVaultKEK()
	before = postCount()
	if code, _, _ = run("backup", "--scheduled"); code == 0 || postCount() != before+1 || !strings.Contains(lastPost(), "vault encryption key") {
		t.Fatalf("expected alert for missing vault key (code=%d)", code)
	}
	_ = store.SetVaultKEK(savedKEK)

	delete(sched.tasks, schedule.DefaultTaskName)
	code, out, _ = run("status")
	if code != 0 || !strings.Contains(out, "Schedule:      missing") || !strings.Contains(out, "not found in Task Scheduler") {
		t.Fatalf("expected missing schedule:\n%s", out)
	}
	if code, out, _ = run("schedule", "--at", "03:00", "--task-name", "fw nightly"); code != 0 {
		t.Fatalf("re-schedule failed: %s", out)
	}
	sched.state = "Disabled"
	sched.lastResult = 0
	if _, out, _ = run("status"); !strings.Contains(out, "Schedule:      disabled") {
		t.Fatalf("expected disabled schedule:\n%s", out)
	}
	sched.state = "Ready"

	_ = store.DeleteTeamsWebhook()
	if _, out, _ = run("status"); !strings.Contains(out, "Teams alerts:  missing") {
		t.Fatalf("expected missing Teams webhook:\n%s", out)
	}

	code, out, errOut = run("schedule", "--remove")
	if code != 0 || len(sched.tasks) != 0 || !strings.Contains(out, `Removed scheduled backup task "fw nightly"`) {
		t.Fatalf("schedule --remove failed (%d): %s\n%s (tasks=%v)", code, out, errOut, sched.tasks)
	}
	if code, out, _ = run("notify", "teams", "--remove"); code != 0 {
		t.Fatalf("notify --remove failed: %s", out)
	}
	code, out, _ = run("status")
	if code != 0 || !strings.Contains(out, "Schedule:      not configured") || !strings.Contains(out, "Teams alerts:  not configured") {
		t.Fatalf("unexpected status after removal:\n%s", out)
	}
	if code, _, errOut = run("notify", "teams", "--test"); code == 0 || !strings.Contains(errOut, "no Teams webhook configured") {
		t.Fatalf("expected --test without webhook to fail, got %d: %s", code, errOut)
	}
}

func TestScheduleStatusStaleAndQueryError(t *testing.T) {
	sched := newFakeScheduler()
	sched.tasks["t"] = schedule.Spec{TaskName: "t", Time: "02:00"}
	sched.lastResult = 0
	app := &App{Secrets: newMemSecrets(), Scheduler: sched}

	created := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	cfg := &config.AppConfig{Schedule: config.ScheduleConfig{
		Enabled: true, TaskName: "t", Time: "02:00",
		CreatedAt: created.Format(time.RFC3339),
		LastRunAt: created.Format(time.RFC3339), LastResult: "success",
	}}

	if st := app.buildScheduleStatus(cfg, created.Add(25*time.Hour)); st.State != stateConfigured {
		t.Fatalf("expected configured within window, got %+v", st)
	}
	st := app.buildScheduleStatus(cfg, created.Add(48*time.Hour))
	if st.State != stateErroring || len(st.Issues) == 0 || !strings.Contains(st.Issues[len(st.Issues)-1], "no scheduled backup has run since") {
		t.Fatalf("expected stale schedule to be erroring, got %+v", st)
	}

	sched.queryErr = errors.New("powershell not available")
	if st := app.buildScheduleStatus(cfg, created.Add(time.Hour)); st.State != stateUnknown {
		t.Fatalf("expected unknown state on query error, got %+v", st)
	}
}
