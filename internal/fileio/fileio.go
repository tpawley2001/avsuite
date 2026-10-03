// Package fileio centralises file access so platform-specific handling lives
// in one place.
//
// On Windows, long paths are handled by the Go standard library: the os and
// syscall packages convert a path to its extended-length ("\\?\") form
// internally when it would exceed MAX_PATH. Prefixing the path ourselves was
// tried and removed, for two reasons:
//
//   - It is redundant, because Go already does it where it is needed.
//   - It is harmful. An extended-length path disables normalisation, and the
//     prefixed string is what would then be handed to clamd and to YARA,
//     neither of which expects a \\?\ path.
//
// The indirection is kept because every file access in the suite goes through
// it, which is where any future platform handling belongs.
package fileio

import (
	"io/fs"
	"os"
)

// Open opens a file for reading.
func Open(path string) (*os.File, error) {
	return os.Open(path)
}

// Stat stats a path.
func Stat(path string) (fs.FileInfo, error) {
	return os.Stat(path)
}
