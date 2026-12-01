package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"foscfg/internal/config"
	"foscfg/internal/notify"
	"foscfg/internal/secrets"
)

func (a *App) runNotify(args []string) int {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(a.Stderr, "Usage: foscfg notify teams [--url <webhook-url>] [--test] [--remove]")
		return 1
	}
	channel := strings.ToLower(strings.TrimSpace(args[0]))
	if channel != "teams" {
		fmt.Fprintf(a.Stderr, "Error: unknown notification channel %q (supported: teams).\n", args[0])
		return 1
	}
	return a.runNotifyTeams(args[1:])
}

func (a *App) runNotifyTeams(args []string) int {
	fs := flag.NewFlagSet("notify teams", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)

	var (
		urlFlag    string
		testFlag   bool
		removeFlag bool
	)
	fs.StringVar(&urlFlag, "url", "", "Teams Workflows / Incoming Webhook URL (prompted securely if omitted; stored in Windows Credential Manager)")
	fs.BoolVar(&testFlag, "test", false, "Send a test message to the configured webhook")
	fs.BoolVar(&removeFlag, "remove", false, "Remove the Teams webhook and disable alerts")

	if err := fs.Parse(normalizeFlagArgs(args, map[string]bool{"url": true})); err != nil {
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(a.Stderr, "Error: unexpected argument %q.\n", fs.Arg(0))
		return 1
	}

	cfg, err := config.Load(a.HomeDir)
	if err != nil {
		fmt.Fprintf(a.Stderr, "Error loading config: %v\n", err)
		return 1
	}

	if removeFlag {
		if err := a.Secrets.DeleteTeamsWebhook(); err != nil && !errors.Is(err, secrets.ErrNotFound) {
			fmt.Fprintf(a.Stderr, "Error removing Teams webhook from Windows Credential Manager: %v\n", err)
			return 1
		}
		cfg.Notifications.Teams = config.TeamsConfig{}
		if err := config.Save(a.HomeDir, cfg); err != nil {
			fmt.Fprintf(a.Stderr, "Error saving config: %v\n", err)
			return 1
		}
		fmt.Fprintln(a.Stdout, "Removed Microsoft Teams webhook; failure alerts are disabled.")
		return 0
	}

	setURL := isFlagPassed(fs, "url") || !testFlag
	if setURL {
		raw := strings.TrimSpace(urlFlag)
		if raw == "" {
			entered, pErr := a.promptSecret("Teams webhook URL: ")
			if pErr != nil {
				fmt.Fprintf(a.Stderr, "Error reading webhook URL: %v\n", pErr)
				return 1
			}
			raw = strings.TrimSpace(entered)
		}
		host, vErr := notify.ValidateWebhookURL(raw)
		if vErr != nil {
			fmt.Fprintf(a.Stderr, "Error: %v\n", vErr)
			return 1
		}
		if err := a.Secrets.SetTeamsWebhook(raw); err != nil {
			fmt.Fprintf(a.Stderr, "Error storing Teams webhook in Windows Credential Manager: %v\n", err)
			return 1
		}
		cfg.Notifications.Teams = config.TeamsConfig{
			Enabled:      true,
			WebhookHost:  host,
			ConfiguredAt: time.Now().UTC().Format(time.RFC3339),
		}
		if err := config.Save(a.HomeDir, cfg); err != nil {
			fmt.Fprintf(a.Stderr, "Error saving config: %v\n", err)
			return 1
		}
		fmt.Fprintf(a.Stdout, "Saved Microsoft Teams webhook (%s) to Windows Credential Manager (%s).\n", host, secrets.TeamsWebhookTarget)
		fmt.Fprintln(a.Stdout, "foscfg will post an alert to Teams whenever a backup run fails.")
		if !testFlag {
			fmt.Fprintln(a.Stdout, "Send a test message with \"foscfg notify teams --test\".")
		}
	}

	if testFlag {
		if !cfg.Notifications.Teams.Enabled {
			fmt.Fprintln(a.Stderr, "Error: no Teams webhook configured. Run \"foscfg notify teams\" first.")
			return 1
		}
		webhook, gErr := a.Secrets.GetTeamsWebhook()
		if gErr != nil || strings.TrimSpace(webhook) == "" {
			fmt.Fprintln(a.Stderr, "Error: Teams webhook URL not found in Windows Credential Manager. Run \"foscfg notify teams\" to set it again.")
			return 1
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		sendErr := notify.Send(ctx, a.httpClient(), webhook, notify.BuildTestCard(machineName(), time.Now()))
		recordAlert(cfg, sendErr)
		_ = config.Save(a.HomeDir, cfg)
		if sendErr != nil {
			fmt.Fprintf(a.Stderr, "Error sending test message: %v\n", sendErr)
			return 1
		}
		fmt.Fprintln(a.Stdout, "Sent test message to Microsoft Teams.")
	}
	return 0
}

func (a *App) notifyBackupFailure(cfg *config.AppConfig, f notify.BackupFailure) {
	if !cfg.Notifications.Teams.Enabled {
		return
	}
	webhook, err := a.Secrets.GetTeamsWebhook()
	if err != nil || strings.TrimSpace(webhook) == "" {
		err = errors.New("Teams webhook URL not found in Windows Credential Manager")
		recordAlert(cfg, err)
		fmt.Fprintf(a.Stderr, "Warning: could not send Teams alert: %v\n", err)
		return
	}
	if f.Machine == "" {
		f.Machine = machineName()
	}
	if f.Time.IsZero() {
		f.Time = time.Now()
	}
	f.Version = a.Version

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err = notify.Send(ctx, a.httpClient(), webhook, notify.BuildBackupFailureCard(f))
	recordAlert(cfg, err)
	if err != nil {
		fmt.Fprintf(a.Stderr, "Warning: could not send Teams alert: %v\n", err)
		return
	}
	fmt.Fprintln(a.Stderr, "[ALERT] Sent backup failure notification to Microsoft Teams.")
}

func recordAlert(cfg *config.AppConfig, err error) {
	cfg.Notifications.Teams.LastAlertAt = time.Now().UTC().Format(time.RFC3339)
	if err != nil {
		cfg.Notifications.Teams.LastAlertError = err.Error()
	} else {
		cfg.Notifications.Teams.LastAlertError = ""
	}
}

func machineName() string {
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	if h := os.Getenv("COMPUTERNAME"); h != "" {
		return h
	}
	return "unknown host"
}
