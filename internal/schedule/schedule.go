package schedule

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
)

const DefaultTaskName = "foscfg Daily Backup"

var (
	validTime     = regexp.MustCompile(`^([01]?[0-9]|2[0-3]):([0-5][0-9])$`)
	validTaskName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}$`)
)

type Spec struct {
	TaskName         string
	Time             string
	Executable       string
	Arguments        string
	WorkingDir       string
	UserID           string
	RunWhenLoggedOff bool
	Description      string
}

type TaskInfo struct {
	Exists         bool   `json:"exists"`
	State          string `json:"state"`
	LastRunTime    string `json:"last_run_time"`
	NextRunTime    string `json:"next_run_time"`
	LastTaskResult int64  `json:"last_task_result"`
	MissedRuns     int    `json:"missed_runs"`
	Execute        string `json:"execute"`
	Arguments      string `json:"arguments"`
	UserID         string `json:"user_id"`
	LogonType      string `json:"logon_type"`
}

type Scheduler interface {
	Install(spec Spec) error
	Query(taskName string) (TaskInfo, error)
	Delete(taskName string) error
	Run(taskName string) error
}

func NormalizeTime(s string) (string, error) {
	m := validTime.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return "", fmt.Errorf("invalid time %q: use 24-hour HH:MM, e.g. 02:00", s)
	}
	h := m[1]
	if len(h) == 1 {
		h = "0" + h
	}
	return h + ":" + m[2], nil
}

func ValidateTaskName(name string) (string, error) {
	n := strings.TrimSpace(name)
	if !validTaskName.MatchString(n) {
		return "", fmt.Errorf("invalid task name %q: use 1-128 characters from [A-Za-z0-9 ._-]", name)
	}
	return n, nil
}

func QuoteArg(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\"") {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for _, r := range s {
		switch r {
		case '\\':
			slashes++
		case '"':
			b.WriteString(strings.Repeat(`\`, slashes*2+1))
			slashes = 0
			b.WriteRune(r)
			continue
		default:
			b.WriteString(strings.Repeat(`\`, slashes))
			slashes = 0
			b.WriteRune(r)
			continue
		}
	}
	b.WriteString(strings.Repeat(`\`, slashes*2))
	b.WriteByte('"')
	return b.String()
}

func BuildTaskXML(spec Spec, now time.Time) (string, error) {
	t, err := NormalizeTime(spec.Time)
	if err != nil {
		return "", err
	}
	start, _ := time.ParseInLocation("2006-01-02 15:04", now.Format("2006-01-02")+" "+t, now.Location())

	logonType := "InteractiveToken"
	if spec.RunWhenLoggedOff {
		logonType = "Password"
	}

	esc := func(s string) string {
		var buf bytes.Buffer
		_ = xml.EscapeText(&buf, []byte(s))
		return buf.String()
	}

	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-16"?>` + "\n")
	b.WriteString(`<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">` + "\n")
	b.WriteString("  <RegistrationInfo>\n")
	b.WriteString("    <Author>foscfg</Author>\n")
	fmt.Fprintf(&b, "    <Description>%s</Description>\n", esc(spec.Description))
	b.WriteString("  </RegistrationInfo>\n")
	b.WriteString("  <Triggers>\n    <CalendarTrigger>\n")
	fmt.Fprintf(&b, "      <StartBoundary>%s</StartBoundary>\n", start.Format("2006-01-02T15:04:05"))
	b.WriteString("      <Enabled>true</Enabled>\n")
	b.WriteString("      <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>\n")
	b.WriteString("    </CalendarTrigger>\n  </Triggers>\n")
	b.WriteString("  <Principals>\n    <Principal id=\"Author\">\n")
	if spec.UserID != "" {
		fmt.Fprintf(&b, "      <UserId>%s</UserId>\n", esc(spec.UserID))
	}
	fmt.Fprintf(&b, "      <LogonType>%s</LogonType>\n", logonType)
	b.WriteString("      <RunLevel>LeastPrivilege</RunLevel>\n")
	b.WriteString("    </Principal>\n  </Principals>\n")
	b.WriteString("  <Settings>\n")
	b.WriteString("    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n")
	b.WriteString("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n")
	b.WriteString("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n")
	b.WriteString("    <StartWhenAvailable>true</StartWhenAvailable>\n")
	b.WriteString("    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n")
	b.WriteString("    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>\n")
	b.WriteString("    <AllowStartOnDemand>true</AllowStartOnDemand>\n")
	b.WriteString("    <Enabled>true</Enabled>\n")
	b.WriteString("    <Hidden>false</Hidden>\n")
	b.WriteString("    <ExecutionTimeLimit>PT2H</ExecutionTimeLimit>\n")
	b.WriteString("  </Settings>\n")
	b.WriteString("  <Actions Context=\"Author\">\n    <Exec>\n")
	fmt.Fprintf(&b, "      <Command>%s</Command>\n", esc(spec.Executable))
	if spec.Arguments != "" {
		fmt.Fprintf(&b, "      <Arguments>%s</Arguments>\n", esc(spec.Arguments))
	}
	if spec.WorkingDir != "" {
		fmt.Fprintf(&b, "      <WorkingDirectory>%s</WorkingDirectory>\n", esc(spec.WorkingDir))
	}
	b.WriteString("    </Exec>\n  </Actions>\n</Task>\n")
	return b.String(), nil
}

func DescribeResult(code int64) (desc string, ok bool) {
	switch uint32(code) {
	case 0:
		return "success", true
	case 1:
		return "foscfg reported a backup failure (exit code 1)", false
	case 0x41300:
		return "task is ready to run", true
	case 0x41301:
		return "task is currently running", true
	case 0x41303:
		return "task has not run yet", true
	case 0x41306:
		return "task was terminated", false
	case 0x8004131F:
		return "an instance was already running", false
	case 0x800710E0:
		return "the operator or administrator refused the request (user not logged on?)", false
	case 0xC000013A:
		return "task was interrupted (Ctrl+C / shutdown)", false
	case 0x80070005:
		return "access denied", false
	}
	return fmt.Sprintf("exit code 0x%X", uint32(code)), false
}

type Schtasks struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

func (s *Schtasks) Install(spec Spec) error {
	name, err := ValidateTaskName(spec.TaskName)
	if err != nil {
		return err
	}
	doc, err := BuildTaskXML(spec, time.Now())
	if err != nil {
		return err
	}

	dir, err := os.MkdirTemp("", "foscfg-task-")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(dir)
	xmlPath := filepath.Join(dir, "task.xml")
	if err := os.WriteFile(xmlPath, encodeUTF16LE(doc), 0o600); err != nil {
		return fmt.Errorf("write task XML: %w", err)
	}

	args := []string{"/Create", "/TN", name, "/XML", xmlPath, "/F"}
	if spec.RunWhenLoggedOff {
		args = append(args, "/RU", spec.UserID, "/RP", "*")
	}
	cmd := exec.Command("schtasks.exe", args...)
	cmd.Stdin = s.Stdin
	cmd.Stdout = s.Stdout
	cmd.Stderr = s.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("schtasks /Create failed: %w", err)
	}
	return nil
}

func (s *Schtasks) Delete(taskName string) error {
	out, err := exec.Command("schtasks.exe", "/Delete", "/TN", taskName, "/F").CombinedOutput()
	if err != nil {
		return fmt.Errorf("schtasks /Delete failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *Schtasks) Run(taskName string) error {
	out, err := exec.Command("schtasks.exe", "/Run", "/TN", taskName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("schtasks /Run failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

const queryScript = `$ErrorActionPreference = 'Stop'
$t = Get-ScheduledTask -TaskPath '\' -TaskName $env:FOSCFG_TASK_NAME -ErrorAction SilentlyContinue
if (-not $t) { '{"exists":false}'; exit 0 }
$i = $t | Get-ScheduledTaskInfo
$a = $t.Actions | Select-Object -First 1
function D($v) { if ($v -and $v.Year -gt 2000) { $v.ToString('yyyy-MM-dd HH:mm:ss') } else { '' } }
[pscustomobject]@{
  exists = $true
  state = [string]$t.State
  last_run_time = (D $i.LastRunTime)
  next_run_time = (D $i.NextRunTime)
  last_task_result = [int64]$i.LastTaskResult
  missed_runs = [int]$i.NumberOfMissedRuns
  execute = [string]$a.Execute
  arguments = [string]$a.Arguments
  user_id = [string]$t.Principal.UserId
  logon_type = [string]$t.Principal.LogonType
} | ConvertTo-Json -Compress`

func (s *Schtasks) Query(taskName string) (TaskInfo, error) {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-EncodedCommand", base64.StdEncoding.EncodeToString(encodeUTF16LENoBOM(queryScript)))
	cmd.Env = append(os.Environ(), "FOSCFG_TASK_NAME="+taskName)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return TaskInfo{}, fmt.Errorf("query Task Scheduler: %s", msg)
	}
	return parseQueryOutput(stdout.Bytes())
}

func parseQueryOutput(out []byte) (TaskInfo, error) {
	trimmed := bytes.TrimSpace(out)
	if idx := bytes.LastIndexByte(trimmed, '\n'); idx >= 0 {
		trimmed = bytes.TrimSpace(trimmed[idx+1:])
	}
	var info TaskInfo
	if err := json.Unmarshal(trimmed, &info); err != nil {
		return TaskInfo{}, errors.New("unexpected Task Scheduler query output")
	}
	return info, nil
}

func encodeUTF16LENoBOM(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[i*2:], v)
	}
	return b
}

func encodeUTF16LE(s string) []byte {
	return append([]byte{0xFF, 0xFE}, encodeUTF16LENoBOM(s)...)
}
