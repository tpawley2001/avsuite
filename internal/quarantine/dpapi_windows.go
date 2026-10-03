//go:build windows

package quarantine

import (
	"errors"
	"syscall"
	"unsafe"
)

// DPAPI bindings. CryptProtectData ties the wrapped blob to the current user
// and machine, so the quarantine key is useless if the key file is copied off
// the box.
type dataBlob struct {
	cbData uint32
	pbData *byte
}

var (
	crypt32                = syscall.NewLazyDLL("crypt32.dll")
	procCryptProtectData   = crypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = crypt32.NewProc("CryptUnprotectData")
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	procLocalFree          = kernel32.NewProc("LocalFree")
)

// CRYPTPROTECT_UI_FORBIDDEN: never prompt, which would hang a service.
const cryptProtectUIForbidden = 0x1

func protectKey(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, errors.New("refusing to protect an empty key")
	}
	in := dataBlob{cbData: uint32(len(plain)), pbData: &plain[0]}
	var out dataBlob
	r, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0, 0, 0, 0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 {
		return nil, wrapDPAPIErr("CryptProtectData", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	return blobToBytes(out), nil
}

func unprotectKey(wrapped []byte) ([]byte, error) {
	if len(wrapped) == 0 {
		return nil, errors.New("empty key blob")
	}
	in := dataBlob{cbData: uint32(len(wrapped)), pbData: &wrapped[0]}
	var out dataBlob
	r, _, err := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0, 0, 0, 0,
		cryptProtectUIForbidden,
		uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 {
		return nil, wrapDPAPIErr("CryptUnprotectData", err)
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	return blobToBytes(out), nil
}

// blobToBytes copies the DPAPI output before the caller frees it. Returning a
// slice that aliases the LocalAlloc'd buffer would hand the caller a
// use-after-free: the deferred LocalFree runs before the caller has read it,
// which silently corrupts the key written to disk.
func blobToBytes(b dataBlob) []byte {
	if b.pbData == nil || b.cbData == 0 {
		return nil
	}
	out := make([]byte, b.cbData)
	copy(out, unsafe.Slice(b.pbData, b.cbData))
	return out
}

// The errno returned by LazyProc.Call is always non-nil, so a zero errno must
// not be reported as the failure reason.
func wrapDPAPIErr(fn string, err error) error {
	if errno, ok := err.(syscall.Errno); ok && errno != 0 {
		return errors.New(fn + " failed: " + errno.Error())
	}
	return errors.New(fn + " failed")
}
