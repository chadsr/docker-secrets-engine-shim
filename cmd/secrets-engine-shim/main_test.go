package main

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/chadsr/docker-secrets-engine-shim/internal/credstore/fakehelper"
	"github.com/chadsr/docker-secrets-engine-shim/internal/daemon"
	resolverv1 "github.com/docker/secrets-engine/client/api/resolver/v1"
	rpc "github.com/docker/secrets-engine/plugin/rpc"
)

// Child processes are this binary, told apart by argv[0].
const (
	testDockerPass = "docker-pass"            // argv[0] when re-exec'd as the CLI, see dockerpass_test.go
	testFakeHelper = "docker-credential-fake" // argv[0] when symlinked on PATH as the fake credential helper
)

func TestMain(m *testing.M) {
	switch filepath.Base(os.Args[0]) {
	case testFakeHelper:
		os.Exit(fakehelper.Run())
	case testDockerPass:
		runDockerPass()
		return
	}
	os.Exit(m.Run())
}

// testDaemon serves a daemon with the pass plugin registered on a temp socket, and returns both.
func testDaemon(t *testing.T) (*daemon.Server, string) {
	t.Helper()
	// The plugin's store reads the Docker config: point it at an empty one.
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	socketPath := filepath.Join(t.TempDir(), "daemon.sock")
	srv := daemon.NewServer(socketPath, version, commit, date)
	registerPassPlugin(logrus.WithField("component", "test"), srv)
	go func() { _ = srv.ListenAndServe() }()
	t.Cleanup(func() { require.NoError(t, srv.Close()) })
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		conn, err := net.Dial("unix", socketPath)
		require.NoError(c, err)
		require.NoError(c, conn.Close())
	}, 5*time.Second, 10*time.Millisecond)
	return srv, socketPath
}

// Checked without running: a misnamed copy must not start a daemon.
func TestDispatch(t *testing.T) {
	for name, want := range map[string]func(){
		"docker-pass": runDockerPass, "pass": runDockerPass, "docker-pass.bak": runDockerPass,
		"10-secrets-engine": runNRIPlugin, "docker-secrets-engine-shim": runDaemon,
	} {
		assert.Equal(t, reflect.ValueOf(want).Pointer(), reflect.ValueOf(dispatch(name)).Pointer(), name)
	}
	assert.Nil(t, dispatch("bogus-name"))
}

// The built-in plugin is registered in-process, so it answers from the first request on.
func TestRegisterPassPlugin(t *testing.T) {
	// The store reads the Docker config: point it at an empty one.
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	srv := daemon.NewServer(filepath.Join(t.TempDir(), "test.sock"), version, commit, date)
	registerPassPlugin(logrus.WithField("component", "test"), srv)

	entries := srv.Registry.List()
	require.Len(t, entries, 1)
	assert.Equal(t, cmdDockerPass, entries[0].Name)
	assert.Equal(t, version, entries[0].Version)
	assert.Equal(t, "**", entries[0].Pattern.String())

	// Without a credential helper the store's own error surfaces, never "no plugin registered".
	resolver := &daemon.DaemonResolver{Registry: srv.Registry, Logger: logrus.WithField("component", "test")}
	req := &resolverv1.GetSecretsRequest{}
	req.SetPattern("x")
	_, err := resolver.GetSecrets(t.Context(), req)
	require.Error(t, err)
	assert.Equal(t, rpc.CodeInternal, rpc.CodeOf(err))
	assert.Contains(t, err.Error(), "no credential helper configured")
}
