package daemon

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListenUnixAbsentPathBinds(t *testing.T) {
	// The parent dir does not exist yet.
	path := filepath.Join(t.TempDir(), "docker-secrets-engine", "engine.sock")
	l, err := ListenUnix(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, l.Close()) })

	conn, err := net.DialTimeout("unix", path, time.Second)
	require.NoError(t, err)
	require.NoError(t, conn.Close())
}

func TestListenUnixStaleSocketRemoved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "engine.sock")
	first, err := ListenUnix(path)
	require.NoError(t, err)
	// A crashed daemon cannot unlink its socket: keep the file when the listener closes.
	unixListener := first.(*net.UnixListener)
	unixListener.SetUnlinkOnClose(false)
	require.NoError(t, unixListener.Close())
	require.FileExists(t, path)

	second, err := ListenUnix(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, second.Close()) })

	conn, err := net.DialTimeout("unix", path, time.Second)
	require.NoError(t, err)
	require.NoError(t, conn.Close())
}

func TestListenUnixLiveSocketRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "engine.sock")
	first, err := ListenUnix(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, first.Close()) })

	l, err := ListenUnix(path)
	require.ErrorIs(t, err, ErrSocketInUse)
	require.Nil(t, l)

	// The live listener must be untouched.
	conn, err := net.DialTimeout("unix", path, time.Second)
	require.NoError(t, err)
	require.NoError(t, conn.Close())

	fi, err := os.Lstat(path)
	require.NoError(t, err)
	require.NotZero(t, fi.Mode()&os.ModeSocket)
}

func TestStaleSocket(t *testing.T) {
	refused := &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	timeout := &net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}

	for _, err := range []error{refused, os.ErrNotExist, fmt.Errorf("probing: %w", syscall.ECONNREFUSED)} {
		assert.True(t, staleSocket(err), "%v", err)
	}
	// A full backlog also times out.
	for _, err := range []error{timeout, syscall.EACCES, errors.New("other")} {
		assert.False(t, staleSocket(err), "%v", err)
	}
}

func TestListenUnixNonSocketFileRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "engine.sock")
	require.NoError(t, os.WriteFile(path, []byte("not a socket"), 0o600))

	l, err := ListenUnix(path)
	require.Error(t, err)
	require.Nil(t, l)
	require.FileExists(t, path)
}

func TestListenUnixRefusesUnsafeDirectory(t *testing.T) {
	for _, mode := range []os.FileMode{0o770, 0o707} {
		dir := t.TempDir()
		require.NoError(t, os.Chmod(dir, mode))
		path := filepath.Join(dir, "engine.sock")

		l, err := ListenUnix(path)

		require.ErrorContains(t, err, "writable by no one else")
		require.Nil(t, l)
		require.NoFileExists(t, path)
	}
}

func TestListenUnixAbstractBindExclusive(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("abstract sockets are linux-only")
	}
	path := "@" + fmt.Sprintf("docker-secrets-engine-shim-test/%d-%d.sock", os.Getpid(), time.Now().UnixNano())

	first, err := ListenUnix(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, first.Close()) })

	// Abstract sockets cannot be stolen by unlinking.
	_, err = ListenUnix(path)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrSocketInUse)
}
