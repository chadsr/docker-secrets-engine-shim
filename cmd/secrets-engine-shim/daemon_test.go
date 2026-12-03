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

// --help must not reach daemonMain, which binds the sockets and serves until signalled.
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

	srv := daemon.NewServer(fsSock, version, commit, date)
	go func() { _ = srv.ListenAndServe() }()
	t.Cleanup(func() { require.NoError(t, srv.Close()) })

	// The socket file appears at bind, before listen: only a dial proves the listener is up.
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		conn, err := net.Dial("unix", fsSock)
		require.NoError(c, err)
		require.NoError(c, conn.Close())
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
	t.Cleanup(func() { require.NoError(t, resp.Body.Close()) })
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestHarden(t *testing.T) {
	require.NoError(t, harden())
	dumpable, _, errno := unix.RawSyscall6(unix.SYS_PRCTL, unix.PR_GET_DUMPABLE, 0, 0, 0, 0, 0)
	require.Zero(t, errno)
	assert.Zero(t, dumpable)
}

// A signal ends in a nil error and a serve error is returned; neither leaves a socket file.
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
		return daemon.NewServer(fsSock, version, commit, date), abstract, fs, dir
	}

	t.Run("signal exits cleanly", func(t *testing.T) {
		srv, abstract, fs, dir := newStoppedDaemon(t)
		sigCh := make(chan os.Signal, 1)
		sigCh <- syscall.SIGTERM

		require.NoError(t, serveUntilStopped(srv, abstract, fs, sigCh))
		require.Empty(t, socketFiles(t, dir))
	})

	t.Run("a serve error is returned", func(t *testing.T) {
		srv, abstract, fs, dir := newStoppedDaemon(t)

		err := serveUntilStopped(srv, failingListener{abstract}, fs, make(chan os.Signal))
		require.EqualError(t, err, "boom")
		require.Empty(t, socketFiles(t, dir))
	})
}

// failingListener fails Accept; it still closes the real listener, so the socket file goes.
type failingListener struct{ net.Listener }

func (failingListener) Accept() (net.Conn, error) { return nil, errors.New("boom") }
