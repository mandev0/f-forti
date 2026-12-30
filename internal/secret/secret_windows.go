// Package secret encrypts small secrets for the service's configuration file.
package secret

import (
	"encoding/base64"
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The machine scope lets both the service (LocalSystem) and an administrator
// running fvpn-svc use the value. Any process on this PC could decrypt it, so
// the admin-only ACL of the configuration directory protects it from other
// users; DPAPI protects copies of the file that leave the PC.
const flags = windows.CRYPTPROTECT_UI_FORBIDDEN | windows.CRYPTPROTECT_LOCAL_MACHINE

func blob(b []byte) *windows.DataBlob {
	return &windows.DataBlob{Size: uint32(len(b)), Data: unsafe.SliceData(b)}
}

func take(out *windows.DataBlob) []byte {
	b := append([]byte(nil), unsafe.Slice(out.Data, out.Size)...)
	clear(unsafe.Slice(out.Data, out.Size))
	windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return b
}

// Protect encrypts s with DPAPI and returns base64.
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

// Unprotect reverses Protect.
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
