package schedule

import (
	"encoding/xml"
	"strings"
	"testing"
	"time"
)

func TestNormalizeTime(t *testing.T) {
	for in, want := range map[string]string{"2:00": "02:00", "02:05": "02:05", " 23:59 ": "23:59", "0:00": "00:00"} {
		got, err := NormalizeTime(in)
		if err != nil || got != want {
			t.Errorf("NormalizeTime(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "24:00", "2", "02:60", "2am", "02:00:00"} {
		if _, err := NormalizeTime(bad); err == nil {
			t.Errorf("NormalizeTime(%q) should fail", bad)
		}
	}
}

func TestValidateTaskName(t *testing.T) {
	if _, err := ValidateTaskName(DefaultTaskName); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", `foo\bar`, `a"b`, "x&y", "-lead"} {
		if _, err := ValidateTaskName(bad); err == nil {
			t.Errorf("ValidateTaskName(%q) should fail", bad)
		}
	}
}

func TestQuoteArg(t *testing.T) {
	cases := map[string]string{
		`C:\foscfg`:            `C:\foscfg`,
		`C:\Users\A B\foscfg`:  `"C:\Users\A B\foscfg"`,
		`C:\A B\`:              `"C:\A B\\"`,
		`say "hi"`:             `"say \"hi\""`,
		``:                     `""`,
		`C:\Program Files\x\\`: `"C:\Program Files\x\\\\"`,
	}
	for in, want := range cases {
		if got := QuoteArg(in); got != want {
			t.Errorf("QuoteArg(%q) = %s; want %s", in, got, want)
		}
	}
}

func TestBuildTaskXML(t *testing.T) {
	now := time.Date(2026, 12, 1, 15, 4, 0, 0, time.Local)
	spec := Spec{
		TaskName:    DefaultTaskName,
		Time:        "2:30",
		Executable:  `C:\Tools & Stuff\foscfg.exe`,
		Arguments:   `--home "C:\Users\a b\foscfg" backup --scheduled`,
		WorkingDir:  `C:\Tools & Stuff`,
		UserID:      `CORP\alice`,
		Description: "<daily>",
	}
	doc, err := BuildTaskXML(spec, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"<StartBoundary>2026-12-01T02:30:00</StartBoundary>",
		"<DaysInterval>1</DaysInterval>",
		"<LogonType>InteractiveToken</LogonType>",
		"<UserId>CORP\\alice</UserId>",
		"<StartWhenAvailable>true</StartWhenAvailable>",
		"<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
		"<Command>C:\\Tools &amp; Stuff\\foscfg.exe</Command>",
		"<Description>&lt;daily&gt;</Description>",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("task XML missing %q:\n%s", want, doc)
		}
	}

	var parsed struct {
		Actions struct {
			Exec struct {
				Arguments string `xml:"Arguments"`
			} `xml:"Exec"`
		} `xml:"Actions"`
	}
	dec := xml.NewDecoder(strings.NewReader(strings.Replace(doc, `encoding="UTF-16"`, `encoding="UTF-8"`, 1)))
	if err := dec.Decode(&parsed); err != nil {
		t.Fatalf("task XML not well-formed: %v", err)
	}
	if parsed.Actions.Exec.Arguments != spec.Arguments {
		t.Fatalf("arguments round-trip mismatch: %q", parsed.Actions.Exec.Arguments)
	}

	spec.RunWhenLoggedOff = true
	doc, _ = BuildTaskXML(spec, now)
	if !strings.Contains(doc, "<LogonType>Password</LogonType>") {
		t.Fatalf("expected Password logon type:\n%s", doc)
	}

	if _, err := BuildTaskXML(Spec{Time: "99:00"}, now); err == nil {
		t.Fatal("expected invalid time error")
	}
}

func TestEncodeUTF16LE(t *testing.T) {
	b := encodeUTF16LE("A<")
	want := []byte{0xFF, 0xFE, 'A', 0, '<', 0}
	if string(b) != string(want) {
		t.Fatalf("got % x", b)
	}
}

func TestParseQueryOutput(t *testing.T) {
	info, err := parseQueryOutput([]byte("noise\r\n{\"exists\":true,\"state\":\"Ready\",\"last_run_time\":\"2026-12-01 02:30:01\",\"next_run_time\":\"2026-12-02 02:30:00\",\"last_task_result\":1,\"missed_runs\":0,\"execute\":\"C:\\\\foscfg.exe\"}\r\n"))
	if err != nil || !info.Exists || info.State != "Ready" || info.LastTaskResult != 1 || info.Execute != `C:\foscfg.exe` {
		t.Fatalf("unexpected parse: %+v, %v", info, err)
	}
	info, err = parseQueryOutput([]byte(`{"exists":false}`))
	if err != nil || info.Exists {
		t.Fatalf("unexpected parse: %+v, %v", info, err)
	}
	if _, err := parseQueryOutput([]byte("Get-ScheduledTask : not recognized")); err == nil {
		t.Fatal("expected parse error")
	}
}

func TestDescribeResult(t *testing.T) {
	if d, ok := DescribeResult(0); !ok || d != "success" {
		t.Fatal(d)
	}
	if _, ok := DescribeResult(1); ok {
		t.Fatal("exit code 1 should be a failure")
	}
	if d, ok := DescribeResult(0x41303); !ok || !strings.Contains(d, "not run yet") {
		t.Fatal(d)
	}
	if d, ok := DescribeResult(int64(int32(-2147020576))); ok || !strings.Contains(d, "refused") {
		t.Fatal(d)
	}
	if d, _ := DescribeResult(0x1234); d != "exit code 0x1234" {
		t.Fatal(d)
	}
}
