package cli

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"foscfg/internal/config"
	"foscfg/internal/crypto"
	"foscfg/internal/secrets"
)

func isEncryptionConfigured(cfg *config.AppConfig, store secrets.Store) bool {
	if !cfg.Encryption.Enabled || cfg.Encryption.WrappedRecoveryKEK == "" || cfg.Encryption.RecoverySalt == "" {
		return false
	}
	kekB64, err := store.GetVaultKEK()
	if err != nil || strings.TrimSpace(kekB64) == "" {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(kekB64)
	return err == nil && len(raw) == crypto.KeySize
}

func initEncryption(cfg *config.AppConfig, store secrets.Store, recoveryPassphrase string) (generated string, err error) {
	kek, err := crypto.GenerateRandomBytes(crypto.KeySize)
	if err != nil {
		return "", err
	}
	salt, err := crypto.GenerateRandomBytes(crypto.SaltSize)
	if err != nil {
		return "", err
	}

	pass := strings.TrimSpace(recoveryPassphrase)
	if pass == "" {
		pass, err = crypto.GenerateRecoveryPassphrase()
		if err != nil {
			return "", err
		}
		generated = pass
	}

	recKey := crypto.DeriveRecoveryKey(pass, salt, crypto.PBKDF2Iterations)
	recNonce, wrappedKEK, err := crypto.SealWithKey(recKey, kek)
	if err != nil {
		return "", err
	}

	if err := store.SetVaultKEK(base64.StdEncoding.EncodeToString(kek)); err != nil {
		return "", fmt.Errorf("store vault key in Windows Credential Manager: %w", err)
	}

	cfg.Encryption = config.EncryptionConfig{
		Enabled:            true,
		KDF:                "pbkdf2-sha256",
		Iterations:         crypto.PBKDF2Iterations,
		RecoverySalt:       base64.StdEncoding.EncodeToString(salt),
		WrappedRecoveryKEK: base64.StdEncoding.EncodeToString(wrappedKEK),
		RecoveryNonce:      recNonce,
		InitializedAt:      time.Now().UTC().Format(time.RFC3339),
	}
	return generated, nil
}

func loadVaultKEK(cfg *config.AppConfig, store secrets.Store, recoveryPassphrase string) ([]byte, error) {
	if !cfg.Encryption.Enabled || cfg.Encryption.WrappedRecoveryKEK == "" || cfg.Encryption.RecoverySalt == "" {
		return nil, errors.New("backup encryption and recovery passphrase are not configured; run \"foscfg setup\" first")
	}

	if strings.TrimSpace(recoveryPassphrase) != "" {
		salt, err := base64.StdEncoding.DecodeString(cfg.Encryption.RecoverySalt)
		if err != nil {
			return nil, fmt.Errorf("decode recovery salt: %w", err)
		}
		wrappedKEK, err := base64.StdEncoding.DecodeString(cfg.Encryption.WrappedRecoveryKEK)
		if err != nil {
			return nil, fmt.Errorf("decode wrapped recovery KEK: %w", err)
		}
		recKey := crypto.DeriveRecoveryKey(strings.TrimSpace(recoveryPassphrase), salt, cfg.Encryption.Iterations)
		kek, err := crypto.OpenWithKey(recKey, cfg.Encryption.RecoveryNonce, wrappedKEK)
		if err != nil {
			return nil, errors.New("invalid recovery passphrase")
		}
		return kek, nil
	}

	kekB64, err := store.GetVaultKEK()
	if err != nil {
		return nil, errors.New("vault encryption key not found in Windows Credential Manager; run \"foscfg setup\" or pass --recovery-passphrase")
	}
	kek, err := base64.StdEncoding.DecodeString(kekB64)
	if err != nil || len(kek) != crypto.KeySize {
		return nil, errors.New("invalid vault encryption key in Windows Credential Manager")
	}
	return kek, nil
}
