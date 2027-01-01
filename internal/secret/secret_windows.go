// Package secret encrypts small secrets for the service's configuration file.
package secret

import (
	"encoding/base64"
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// No CRYPTPROTECT_LOCAL_MACHINE: the value is bound to the account that calls
// Protect, which is LocalSystem in the service. A copy of the configuration
// file is then useless to other accounts, on this PC too. Tools that run as an
// administrator must ask the service to encrypt (ipc.OpProtect).
const flags = windows.CRYPTPROTECT_UI_FORBIDDEN

func blob(b []byte) *windows.DataBlob {
	return &windows.DataBlob{Size: uint32(len(b)), Data: unsafe.SliceData(b)}
}

func take(out *windows.DataBlob) []byte {
	b := append([]byte(nil), unsafe.Slice(out.Data, out.Size)...)
	clear(unsafe.Slice(out.Data, out.Size))
	windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return b
}

// Protect encrypts s with DPAPI for the current account and returns base64.
func Protect(s string) (string, error) {
	if s == "" {
		return "", errors.New("empty secret")
	}
	var out windows.DataBlob
	if err := windows.CryptProtectData(blob([]byte(s)), nil, nil, 0, nil, flags, &out); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(take(&out)), nil
}

// Unprotect reverses Protect; it must run under the same account.
func Unprotect(s string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		return "", errors.New("damaged secret")
	}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(blob(b), nil, nil, 0, nil, flags, &out); err != nil {
		return "", err
	}
	return string(take(&out)), nil
}
