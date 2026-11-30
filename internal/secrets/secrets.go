package secrets

import (
	"errors"
	"fmt"
	"strings"
)

// ErrNotFound is returned when a requested credential does not exist in the vault.
var ErrNotFound = errors.New("credential not found")

// Credential represents a secret stored for a FortiOS device.
type Credential struct {
	Username string
	Secret   string
}

// Store defines operations for securely persisting and retrieving device credentials.
type Store interface {
	SetToken(device, token string) error
	GetToken(device string) (string, error)
	DeleteToken(device string) error

	SetPassword(device, username, password string) error
	GetPassword(device string) (username string, password string, err error)
	DeletePassword(device string) error

	DeleteAll(device string) error
}

// TargetName builds a deterministic Windows Credential Manager target identifier.
func TargetName(device, kind string) string {
	return fmt.Sprintf("foscfg:%s:%s", strings.ToLower(strings.TrimSpace(device)), kind)
}
