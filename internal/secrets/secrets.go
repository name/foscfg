package secrets

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
)

var ErrNotFound = errors.New("credential not found")

var Stdin = bufio.NewReader(os.Stdin)

type Credential struct {
	Username string
	Secret   string
}

type Store interface {
	SetToken(device, token string) error
	GetToken(device string) (string, error)
	DeleteToken(device string) error

	SetPassword(device, username, password string) error
	GetPassword(device string) (username string, password string, err error)
	DeletePassword(device string) error

	DeleteAll(device string) error

	SetVaultKEK(kekB64 string) error
	GetVaultKEK() (string, error)
	DeleteVaultKEK() error

	SetTeamsWebhook(url string) error
	GetTeamsWebhook() (string, error)
	DeleteTeamsWebhook() error
}

const (
	VaultKEKTarget     = "foscfg:_vault:kek"
	TeamsWebhookTarget = "foscfg:_notify:teams-webhook"
)

func TargetName(device, kind string) string {
	return fmt.Sprintf("foscfg:%s:%s", strings.ToLower(strings.TrimSpace(device)), kind)
}
