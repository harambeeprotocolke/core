package types

import (
	"os"
	"strconv"
	"strings"
)

// ReadEpochLength returns the slot count of one read epoch. The default is
// ReadEpochSlots (100); operators and tests can override it with the
// HB_READ_EPOCH environment variable (a positive integer).
func ReadEpochLength() uint64 {
	if v := strings.TrimSpace(os.Getenv("HB_READ_EPOCH")); v != "" {
		if n, err := strconv.ParseUint(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return ReadEpochSlots
}

// ReadEpochGrace returns the grace window (in slots) after an epoch boundary
// during which mothers report usage and the primary closes the epoch. The
// default is ReadEpochGraceSlots (10); HB_READ_GRACE overrides it.
func ReadEpochGrace() uint64 {
	if v := strings.TrimSpace(os.Getenv("HB_READ_GRACE")); v != "" {
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			return n
		}
	}
	return ReadEpochGraceSlots
}
