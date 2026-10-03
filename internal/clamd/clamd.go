// Package clamd talks to a running clamd daemon over its TCP protocol.
//
// Using clamd rather than spawning clamscan.exe per file matters: the daemon
// keeps the signature database resident, so a scan costs a socket round-trip
// instead of a process launch plus a ~300 MB database load. That is what makes
// real-time protection viable at all.
package clamd

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"avsuite/internal/fileio"
)

// DefaultAddress is where a stock clamd.conf listens.
const DefaultAddress = "127.0.0.1:3310"

const (
	chunkSize = 64 << 10
	// dialRetries smooths over the momentary unreachability of a daemon that
	// is starting up or reloading, rather than latching "down" — and losing
	// all signature coverage — on the first refused connection.
	dialRetries = 3
	dialBackoff = 400 * time.Millisecond
)

// ErrNotRunning indicates nothing is listening on the configured address.
var ErrNotRunning = errors.New("clamd is not reachable")

// Client is a clamd connection factory. It is safe for concurrent use; each
// call opens its own connection.
type Client struct {
	Address string
	Timeout time.Duration

	// mu guards down, the "daemon proved unreachable" latch.
	mu   sync.Mutex
	down bool
}

// ScanResult is the verdict for one scanned stream.
type ScanResult struct {
	Infected  bool   `json:"infected"`
	Signature string `json:"signature,omitempty"`
	Raw       string `json:"raw,omitempty"`
}

func New(address string, timeout time.Duration) *Client {
	if address == "" {
		address = DefaultAddress
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &Client{Address: address, Timeout: timeout}
}

func (c *Client) dial() (net.Conn, error) {
	var lastErr error
	for attempt := 0; attempt < dialRetries; attempt++ {
		conn, err := net.DialTimeout("tcp", c.Address, c.Timeout)
		if err == nil {
			conn.SetDeadline(time.Now().Add(c.Timeout))
			return conn, nil
		}
		lastErr = err
		time.Sleep(dialBackoff)
	}
	return nil, fmt.Errorf("%w: %v", ErrNotRunning, lastErr)
}

// command sends a NUL-terminated command and returns the trimmed reply.
func (c *Client) command(cmd string) (string, error) {
	conn, err := c.dial()
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "z"+cmd+"\x00"); err != nil {
		return "", err
	}
	return readReply(conn)
}

// readReply reads until the NUL terminator or EOF.
func readReply(r io.Reader) (string, error) {
	var sb strings.Builder
	br := bufio.NewReader(r)
	for {
		b, err := br.ReadByte()
		if err != nil {
			if err == io.EOF && sb.Len() > 0 {
				break
			}
			return sb.String(), err
		}
		if b == 0 {
			break
		}
		sb.WriteByte(b)
	}
	return strings.TrimRight(sb.String(), "\r\n"), nil
}

// Ping verifies the daemon is alive and responding.
func (c *Client) Ping() error {
	out, err := c.command("PING")
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(out), "PONG") {
		return fmt.Errorf("unexpected PING reply: %q", out)
	}
	return nil
}

// Version returns the daemon's version banner.
func (c *Client) Version() (string, error) { return c.command("VERSION") }

// Reload asks the daemon to re-read its signature database, which is how a
// freshclam update is picked up without dropping protection.
func (c *Client) Reload() error {
	out, err := c.command("RELOAD")
	if err != nil {
		return err
	}
	if !strings.Contains(strings.ToLower(out), "reload") &&
		!strings.Contains(strings.ToLower(out), "ok") {
		return fmt.Errorf("unexpected RELOAD reply: %q", out)
	}
	return nil
}

// ResetDownLatch clears the "daemon is unreachable" flag the engine latches
// after a failed dial. Call it from a health checker that has since confirmed
// the daemon is back, so coverage resumes without restarting the process.
func (c *Client) ResetDownLatch() {
	c.mu.Lock()
	c.down = false
	c.mu.Unlock()
}

// IsDown reports whether the client has latched the daemon as unreachable.
func (c *Client) IsDown() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.down
}

// SetDown updates the unreachable latch.
func (c *Client) SetDown(down bool) {
	c.mu.Lock()
	c.down = down
	c.mu.Unlock()
}

// Stats returns clamd's internal statistics block.
func (c *Client) Stats() (string, error) { return c.command("STATS") }

// ScanStream streams r to the daemon with INSTREAM. Nothing is written to
// disk, so locked, long-path and temporary files are all scannable.
func (c *Client) ScanStream(r io.Reader) (*ScanResult, error) {
	conn, err := c.dial()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if _, err := io.WriteString(conn, "zINSTREAM\x00"); err != nil {
		return nil, err
	}

	buf := make([]byte, chunkSize)
	var hdr [4]byte
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			binary.BigEndian.PutUint32(hdr[:], uint32(n))
			if _, werr := conn.Write(hdr[:]); werr != nil {
				return nil, werr
			}
			if _, werr := conn.Write(buf[:n]); werr != nil {
				return nil, werr
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, rerr
		}
	}
	// Zero-length chunk terminates the stream.
	if _, err := conn.Write([]byte{0, 0, 0, 0}); err != nil {
		return nil, err
	}

	raw, err := readReply(conn)
	if err != nil {
		return nil, err
	}
	return parseReply(raw)
}

// ScanFile streams a file from disk to the daemon.
func (c *Client) ScanFile(path string) (*ScanResult, error) {
	f, err := fileio.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return c.ScanStream(f)
}

// ScanPath asks the daemon to scan a path on its own filesystem. This is
// faster for large trees because the file never crosses the socket, but it
// requires clamd to share the client's filesystem view.
func (c *Client) ScanPath(path string) (*ScanResult, error) {
	out, err := c.command("SCAN " + path)
	if err != nil {
		return nil, err
	}
	return parseReply(out)
}

// parseReply handles clamd's "<id>: <verdict>" reply format, covering
// "OK", "<signature> FOUND" and "<error> ERROR".
func parseReply(raw string) (*ScanResult, error) {
	res := &ScanResult{Raw: raw}
	// A stray NUL can survive if a caller hands us a raw socket buffer.
	s := strings.TrimSpace(strings.ReplaceAll(raw, "\x00", ""))
	if s == "" {
		return res, errors.New("empty reply from clamd")
	}
	// The identifier is everything up to the first ": ".
	verdict := s
	if i := strings.Index(s, ": "); i >= 0 {
		verdict = s[i+2:]
	}
	switch {
	case strings.HasSuffix(verdict, " FOUND"):
		res.Infected = true
		res.Signature = strings.TrimSuffix(verdict, " FOUND")
	case verdict == "OK":
		// Clean.
	case strings.HasSuffix(verdict, " ERROR"):
		return res, fmt.Errorf("clamd error: %s", strings.TrimSuffix(verdict, " ERROR"))
	default:
		return res, fmt.Errorf("unrecognised clamd reply: %q", raw)
	}
	return res, nil
}
