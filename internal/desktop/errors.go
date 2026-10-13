package desktop

import "errors"

// ErrUnsupported is returned by helpers with no implementation on this OS.
var ErrUnsupported = errors.New("not supported on this platform")
