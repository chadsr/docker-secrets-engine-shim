package daemon

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// ErrSocketInUse means a live listener owns the socket; do not remove the file.
var ErrSocketInUse = errors.New("socket in use by another process")

const probeTimeout = 500 * time.Millisecond

// ListenUnix removes a stale socket file before binding; a live socket or non-socket file is an error.
func ListenUnix(path string) (net.Listener, error) {
	if !strings.HasPrefix(path, "@") {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("creating socket directory: %w", err)
		}
		if err := checkSocketDir(filepath.Dir(path)); err != nil {
			return nil, err
		}
		if fi, err := os.Lstat(path); err == nil {
			if fi.Mode()&os.ModeSocket == 0 {
				return nil, fmt.Errorf("%s exists and is not a socket", path)
			}
			switch err := probeSocket(path); {
			case err == nil:
				return nil, fmt.Errorf("another daemon is already listening on %s: %w", path, ErrSocketInUse)
			case !staleSocket(err):
				return nil, fmt.Errorf("probing socket %s: %w", path, err)
			}
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("removing stale socket %s: %w", path, err)
			}
		}
	}

	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listening on %s: %w", path, err)
	}
	return l, nil
}

// checkSocketDir refuses a directory other users can write: they could replace the socket with their own.
// shortcut: ancestors are not checked, upgrade if a shared XDG_CACHE_HOME matters.
func checkSocketDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("checking socket directory: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() || st.Uid != OwnUID() || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("socket directory %s must be this user's and writable by no one else", dir)
	}
	return nil
}

// probeSocket dials path; a nil error means a live listener answered.
func probeSocket(path string) error {
	conn, err := net.DialTimeout("unix", path, probeTimeout)
	if err != nil {
		return err
	}
	return conn.Close()
}

// staleSocket reports whether a failed probe means nothing listens on the path.
// A timeout does not count: a live listener with a full backlog times out too.
func staleSocket(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, os.ErrNotExist)
}
