package secrets

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	credTypeGeneric          uint32 = 1
	credPersistLocalMachine  uint32 = 2
	errNotFoundWin32         uint32 = 1168
	enableEchoInput          uint32 = 0x0004
)

var (
	advapi32     = syscall.NewLazyDLL("advapi32.dll")
	procCredRead = advapi32.NewProc("CredReadW")
	procCredWrite = advapi32.NewProc("CredWriteW")
	procCredDelete = advapi32.NewProc("CredDeleteW")
	procCredFree   = advapi32.NewProc("CredFree")

	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode = kernel32.NewProc("SetConsoleMode")
)

type filetime struct {
	LowDateTime  uint32
	HighDateTime uint32
}

type winCredential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

type WindowsCredStore struct{}

func NewWindowsCredStore() *WindowsCredStore {
	return &WindowsCredStore{}
}

func (s *WindowsCredStore) SetToken(device, token string) error {
	return writeGenericCred(TargetName(device, "token"), "api-token", token, "foscfg FortiOS API token")
}

func (s *WindowsCredStore) GetToken(device string) (string, error) {
	_, secret, err := readGenericCred(TargetName(device, "token"))
	return secret, err
}

func (s *WindowsCredStore) DeleteToken(device string) error {
	return deleteGenericCred(TargetName(device, "token"))
}

func (s *WindowsCredStore) SetPassword(device, username, password string) error {
	return writeGenericCred(TargetName(device, "password"), username, password, "foscfg FortiOS admin credential")
}

func (s *WindowsCredStore) GetPassword(device string) (string, string, error) {
	return readGenericCred(TargetName(device, "password"))
}

func (s *WindowsCredStore) DeletePassword(device string) error {
	return deleteGenericCred(TargetName(device, "password"))
}

func (s *WindowsCredStore) DeleteAll(device string) error {
	var errs []error
	if err := s.DeleteToken(device); err != nil && !errors.Is(err, ErrNotFound) {
		errs = append(errs, err)
	}
	if err := s.DeletePassword(device); err != nil && !errors.Is(err, ErrNotFound) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (s *WindowsCredStore) SetVaultKEK(kekB64 string) error {
	return writeGenericCred(VaultKEKTarget, "vault-kek", kekB64, "foscfg backup encryption key")
}

func (s *WindowsCredStore) GetVaultKEK() (string, error) {
	_, secret, err := readGenericCred(VaultKEKTarget)
	return secret, err
}

func (s *WindowsCredStore) DeleteVaultKEK() error {
	return deleteGenericCred(VaultKEKTarget)
}

func (s *WindowsCredStore) SetTeamsWebhook(url string) error {
	return writeGenericCred(TeamsWebhookTarget, "teams-webhook", url, "foscfg Microsoft Teams webhook URL")
}

func (s *WindowsCredStore) GetTeamsWebhook() (string, error) {
	_, secret, err := readGenericCred(TeamsWebhookTarget)
	return secret, err
}

func (s *WindowsCredStore) DeleteTeamsWebhook() error {
	return deleteGenericCred(TeamsWebhookTarget)
}

func writeGenericCred(target, username, secret, comment string) error {
	targetPtr, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	userPtr, err := syscall.UTF16PtrFromString(username)
	if err != nil {
		return err
	}
	commentPtr, err := syscall.UTF16PtrFromString(comment)
	if err != nil {
		return err
	}

	u16 := utf16.Encode([]rune(secret))
	blob := make([]byte, len(u16)*2)
	for i, v := range u16 {
		blob[i*2] = byte(v)
		blob[i*2+1] = byte(v >> 8)
	}

	var blobPtr *byte
	if len(blob) > 0 {
		blobPtr = &blob[0]
	}

	cred := winCredential{
		Type:               credTypeGeneric,
		TargetName:         targetPtr,
		Comment:            commentPtr,
		CredentialBlobSize: uint32(len(blob)),
		CredentialBlob:     blobPtr,
		Persist:            credPersistLocalMachine,
		UserName:           userPtr,
	}

	r1, _, callErr := procCredWrite.Call(uintptr(unsafe.Pointer(&cred)), 0)
	if r1 == 0 {
		return fmt.Errorf("CredWriteW(%s): %w", target, callErr)
	}
	return nil
}

func readGenericCred(target string) (string, string, error) {
	targetPtr, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return "", "", err
	}

	var credPtr *winCredential
	r1, _, callErr := procCredRead.Call(
		uintptr(unsafe.Pointer(targetPtr)),
		uintptr(credTypeGeneric),
		0,
		uintptr(unsafe.Pointer(&credPtr)),
	)
	if r1 == 0 {
		if errno, ok := callErr.(syscall.Errno); ok && uint32(errno) == errNotFoundWin32 {
			return "", "", ErrNotFound
		}
		return "", "", fmt.Errorf("CredReadW(%s): %w", target, callErr)
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(credPtr)))

	username := ""
	if credPtr.UserName != nil {
		username = utf16PtrToString(credPtr.UserName)
	}

	secret := ""
	if credPtr.CredentialBlob != nil && credPtr.CredentialBlobSize > 0 {
		raw := unsafe.Slice(credPtr.CredentialBlob, credPtr.CredentialBlobSize)
		if len(raw)%2 == 0 {
			u16 := make([]uint16, len(raw)/2)
			for i := range u16 {
				u16[i] = uint16(raw[i*2]) | uint16(raw[i*2+1])<<8
			}
			secret = string(utf16.Decode(u16))
		} else {
			secret = string(raw)
		}
	}

	return username, secret, nil
}

func deleteGenericCred(target string) error {
	targetPtr, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return err
	}
	r1, _, callErr := procCredDelete.Call(
		uintptr(unsafe.Pointer(targetPtr)),
		uintptr(credTypeGeneric),
		0,
	)
	if r1 == 0 {
		if errno, ok := callErr.(syscall.Errno); ok && uint32(errno) == errNotFoundWin32 {
			return ErrNotFound
		}
		return fmt.Errorf("CredDeleteW(%s): %w", target, callErr)
	}
	return nil
}

func utf16PtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	var u16 []uint16
	for ptr := p; *ptr != 0; ptr = (*uint16)(unsafe.Add(unsafe.Pointer(ptr), 2)) {
		u16 = append(u16, *ptr)
	}
	return string(utf16.Decode(u16))
}

func ReadSecretPrompt(prompt string) (string, error) {
	fmt.Fprint(os.Stdout, prompt)
	handle := os.Stdin.Fd()
	var mode uint32
	r1, _, _ := procGetConsoleMode.Call(handle, uintptr(unsafe.Pointer(&mode)))
	if r1 != 0 {
		newMode := mode &^ enableEchoInput
		procSetConsoleMode.Call(handle, uintptr(newMode))
		defer func() {
			procSetConsoleMode.Call(handle, uintptr(mode))
			fmt.Fprintln(os.Stdout)
		}()
	}

	reader := bufio.NewReader(os.Stdin)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
