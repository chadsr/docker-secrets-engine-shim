package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/chadsr/docker-secrets-engine-shim/internal/daemon"
)

// isolateCache points XDG_CACHE_HOME at a temp dir, so tests can assert the socket dir is never created.
func isolateCache(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", dir)
	return filepath.Join(dir, "docker-secrets-engine")
}

// --help must not start the daemon, which would unlink the live daemon's socket.
func TestDaemonCommandHelp(t *testing.T) {
	socketDir := isolateCache(t)

	var out bytes.Buffer
	root := newDaemonCommand()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"--help"})
	require.NoError(t, root.Execute())
	require.Contains(t, out.String(), "Usage:")
	require.Contains(t, out.String(), "docker-secrets-engine-shim")
	require.NoDirExists(t, socketDir)
}

func TestDaemonCommandShortHelp(t *testing.T) {
	socketDir := isolateCache(t)

	root := newDaemonCommand()
	root.SetArgs([]string{"-h"})
	require.NoError(t, root.Execute())
	require.NoDirExists(t, socketDir)
}

func TestDaemonCommandVersion(t *testing.T) {
	socketDir := isolateCache(t)

	var out bytes.Buffer
	root := newDaemonCommand()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"--version"})
	require.NoError(t, root.Execute())
	require.Contains(t, out.String(), version)
	require.NoDirExists(t, socketDir)
}

func TestDaemonCommandUnknownFlagFails(t *testing.T) {
	socketDir := isolateCache(t)

	root := newDaemonCommand()
	root.SetArgs([]string{"--frobnicate"})
	require.Error(t, root.Execute())
	require.NoDirExists(t, socketDir)
}

func TestDaemonCommandRejectsPositionalArgs(t *testing.T) {
	socketDir := isolateCache(t)

	root := newDaemonCommand()
	root.SetArgs([]string{"oops"})
	require.Error(t, root.Execute())
	require.NoDirExists(t, socketDir)
}

func TestSecondStartDoesNotDisturbLiveDaemon(t *testing.T) {
	fsSock := filepath.Join(t.TempDir(), "engine.sock")

	srv := daemon.NewServer(fsSock, engineName, version, commit, date)
	go srv.ListenAndServe()
	t.Cleanup(func() { srv.Close() })

	require.Eventually(t, func() bool {
		_, err := os.Stat(fsSock)
		return err == nil
	}, 5*time.Second, 10*time.Millisecond)

	_, err := daemon.ListenUnix(fsSock)
	require.ErrorIs(t, err, daemon.ErrSocketInUse)

	require.FileExists(t, fsSock)

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", fsSock)
			},
		},
	}
	resp, err := client.Get("http://daemon/health")
	require.NoError(t, err)
	t.Cleanup(func() { resp.Body.Close() })
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestHarden(t *testing.T) {
	require.NoError(t, harden())
	dumpable, _, errno := unix.RawSyscall6(unix.SYS_PRCTL, unix.PR_GET_DUMPABLE, 0, 0, 0, 0, 0)
	require.Zero(t, errno)
	assert.Zero(t, dumpable)
}

// A signal ends in a nil error, a plugin exit in an error; neither leaves a socket file.
func TestServeUntilStopped(t *testing.T) {
	socketFiles := func(t *testing.T, dir string) []string {
		t.Helper()
		names, err := filepath.Glob(filepath.Join(dir, "*.sock"))
		require.NoError(t, err)
		return names
	}
	newStoppedDaemon := func(t *testing.T) (*daemon.Server, net.Listener, net.Listener, string) {
		t.Helper()
		dir := t.TempDir()
		abstract, err := daemon.ListenUnix(filepath.Join(dir, "abstract.sock"))
		require.NoError(t, err)
		fsSock := filepath.Join(dir, "engine.sock")
		fs, err := daemon.ListenUnix(fsSock)
		require.NoError(t, err)
		return daemon.NewServer(fsSock, engineName, version, commit, date), abstract, fs, dir
	}

	t.Run("signal exits cleanly", func(t *testing.T) {
		srv, abstract, fs, dir := newStoppedDaemon(t)
		sigCh := make(chan os.Signal, 1)
		sigCh <- syscall.SIGTERM

		require.NoError(t, serveUntilStopped(srv, abstract, fs, sigCh, make(chan error)))
		require.Empty(t, socketFiles(t, dir))
	})

	t.Run("a crashed plugin is an error", func(t *testing.T) {
		srv, abstract, fs, dir := newStoppedDaemon(t)
		pluginEnded := make(chan error, 1)
		pluginEnded <- errors.New("docker-pass plugin stopped")

		err := serveUntilStopped(srv, abstract, fs, make(chan os.Signal), pluginEnded)
		require.EqualError(t, err, "docker-pass plugin stopped")
		require.Empty(t, socketFiles(t, dir))
	})

	// Seen first when systemd's signal to the plugin lands before the daemon's own.
	t.Run("a signaled plugin is a stop", func(t *testing.T) {
		srv, abstract, fs, _ := newStoppedDaemon(t)
		pluginEnded := make(chan error, 1)
		pluginEnded <- nil

		require.NoError(t, serveUntilStopped(srv, abstract, fs, make(chan os.Signal), pluginEnded))
	})
}

func TestExitCause(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		assert.NoError(t, exitCause(syscall.WaitStatus(sig)), "signal %d", sig)
	}
	// wait4 keeps the exit status in the bits above the signal number.
	for _, ws := range []syscall.WaitStatus{1 << 8, syscall.WaitStatus(syscall.SIGKILL)} {
		assert.EqualError(t, exitCause(ws), "docker-pass plugin stopped")
	}
}
