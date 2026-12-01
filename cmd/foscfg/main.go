package main

import (
	"fmt"
	"os"

	"foscfg/internal/cli"
	"foscfg/internal/config"
	"foscfg/internal/secrets"
)

var version = "0.3.0"

func main() {
	homeDir, err := config.DefaultHomeDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error resolving foscfg home directory: %v\n", err)
		os.Exit(1)
	}

	app := &cli.App{
		HomeDir:      homeDir,
		Stdout:       os.Stdout,
		Stderr:       os.Stderr,
		Secrets:      secrets.NewWindowsCredStore(),
		PromptSecret: secrets.ReadSecretPrompt,
		Version:      version,
	}

	os.Exit(app.Run(os.Args[1:]))
}
