//go:build !windows

package secrets

import "errors"

func ReadSecretPrompt(prompt string) (string, error) {
	return "", errors.New("secure prompt is only supported on Windows")
}
