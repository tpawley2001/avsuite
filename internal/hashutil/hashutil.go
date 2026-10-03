// Package hashutil computes the digests used for detection and reporting.
package hashutil

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"

	"avsuite/internal/fileio"
)

// Sums holds the three digests malware feeds conventionally index on.
type Sums struct {
	MD5    string `json:"md5"`
	SHA1   string `json:"sha1"`
	SHA256 string `json:"sha256"`
}

// File hashes a file in a single pass, reading at most limit bytes.
// A limit of zero means the whole file.
func File(path string, limit int64) (Sums, int64, error) {
	f, err := fileio.Open(path)
	if err != nil {
		return Sums{}, 0, err
	}
	defer f.Close()
	return Stream(f, limit)
}

// Stream hashes r, returning the sums and the number of bytes consumed.
func Stream(r io.Reader, limit int64) (Sums, int64, error) {
	m, s1, s256 := md5.New(), sha1.New(), sha256.New()
	writers := []io.Writer{m, s1, s256}
	h := io.MultiWriter(writers...)

	var n int64
	var err error
	if limit > 0 {
		n, err = io.Copy(h, io.LimitReader(r, limit))
	} else {
		n, err = io.Copy(h, r)
	}
	if err != nil {
		return Sums{}, n, err
	}
	return Sums{
		MD5:    hex.EncodeToString(m.Sum(nil)),
		SHA1:   hex.EncodeToString(s1.Sum(nil)),
		SHA256: hex.EncodeToString(s256.Sum(nil)),
	}, n, nil
}

// Hashers returns the writers needed to hash incrementally, so a caller that
// already streams a file (the clamd INSTREAM path) does not read it twice.
func Hashers() (Sums, []hash.Hash) {
	m, s1, s256 := md5.New(), sha1.New(), sha256.New()
	return Sums{}, []hash.Hash{m, s1, s256}
}

// Finish renders the incremental hashers from Hashers into a Sums value.
func Finish(hs []hash.Hash) Sums {
	return Sums{
		MD5:    hex.EncodeToString(hs[0].Sum(nil)),
		SHA1:   hex.EncodeToString(hs[1].Sum(nil)),
		SHA256: hex.EncodeToString(hs[2].Sum(nil)),
	}
}

// Writers adapts Hashers' output for use with io.MultiWriter.
func Writers(hs []hash.Hash) []io.Writer {
	out := make([]io.Writer, len(hs))
	for i, h := range hs {
		out[i] = h
	}
	return out
}
