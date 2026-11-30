package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	KeySize          = 32
	SaltSize         = 16
	PBKDF2Iterations = 600000
	passAlphabet     = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

func GenerateRandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, err
	}
	return b, nil
}

func GenerateRecoveryPassphrase() (string, error) {
	raw, err := GenerateRandomBytes(24)
	if err != nil {
		return "", err
	}
	var groups []string
	var cur strings.Builder
	for i, b := range raw {
		cur.WriteByte(passAlphabet[int(b)%len(passAlphabet)])
		if (i+1)%4 == 0 {
			groups = append(groups, cur.String())
			cur.Reset()
		}
	}
	return strings.Join(groups, "-"), nil
}

func DeriveRecoveryKey(passphrase string, salt []byte, iterations int) []byte {
	if iterations <= 0 {
		iterations = PBKDF2Iterations
	}
	return pbkdf2SHA256([]byte(passphrase), salt, iterations, KeySize)
}

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := func(key, data []byte) []byte {
		h := hmac.New(sha256.New, key)
		h.Write(data)
		return h.Sum(nil)
	}
	numBlocks := (keyLen + sha256.Size - 1) / sha256.Size
	var dk []byte
	for block := 1; block <= numBlocks; block++ {
		u := make([]byte, len(salt)+4)
		copy(u, salt)
		u[len(salt)] = byte(block >> 24)
		u[len(salt)+1] = byte(block >> 16)
		u[len(salt)+2] = byte(block >> 8)
		u[len(salt)+3] = byte(block)
		u = prf(password, u)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 2; i <= iter; i++ {
			u = prf(password, u)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func SealWithKey(key, plaintext []byte) (string, []byte, error) {
	if len(key) != KeySize {
		return "", nil, fmt.Errorf("invalid key length %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", nil, err
	}
	nonce, err := GenerateRandomBytes(gcm.NonceSize())
	if err != nil {
		return "", nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(nonce), ct, nil
}

func OpenWithKey(key []byte, nonceB64 string, ciphertext []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("invalid key length %d", len(key))
	}
	nonce, err := base64.StdEncoding.DecodeString(nonceB64)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, errors.New("invalid nonce size")
	}
	pt, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, errors.New("decryption failed (invalid key or corrupted data)")
	}
	return pt, nil
}

func EncryptSnapshot(kek, plaintext []byte) (wrappedDEKB64, wrappedNonceB64, dataNonceB64 string, ciphertext []byte, err error) {
	dek, err := GenerateRandomBytes(KeySize)
	if err != nil {
		return "", "", "", nil, err
	}
	dataNonceB64, ciphertext, err = SealWithKey(dek, plaintext)
	if err != nil {
		return "", "", "", nil, err
	}
	wrappedNonceB64, wrappedDEK, err := SealWithKey(kek, dek)
	if err != nil {
		return "", "", "", nil, err
	}
	wrappedDEKB64 = base64.StdEncoding.EncodeToString(wrappedDEK)
	return wrappedDEKB64, wrappedNonceB64, dataNonceB64, ciphertext, nil
}

func DecryptSnapshot(kek []byte, wrappedDEKB64, wrappedNonceB64, dataNonceB64 string, ciphertext []byte) ([]byte, error) {
	wrappedDEK, err := base64.StdEncoding.DecodeString(wrappedDEKB64)
	if err != nil {
		return nil, fmt.Errorf("decode wrapped DEK: %w", err)
	}
	dek, err := OpenWithKey(kek, wrappedNonceB64, wrappedDEK)
	if err != nil {
		return nil, fmt.Errorf("unwrap DEK: %w", err)
	}
	return OpenWithKey(dek, dataNonceB64, ciphertext)
}
