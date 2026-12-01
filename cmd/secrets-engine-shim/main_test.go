package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"

	"github.com/chadsr/docker-secrets-engine-shim/internal/credstore/fakehelper"
	"github.com/chadsr/docker-secrets-engine-shim/internal/daemon"
)

// Re-exec'd children are this binary, told apart by argv[0].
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

// Exercises the launch wiring an SDK upgrade can silently break:
// fd passing, PluginConfigFromEngine, yamux registration.
func TestStartPluginHandshake(t *testing.T) {
	// The child reads the Docker config: point it at an empty one.
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	socketPath := filepath.Join(t.TempDir(), "test.sock")
	srv := daemon.NewServer(socketPath, engineName, version, commit, date)
	go srv.ListenAndServe()
	t.Cleanup(func() { srv.Close() })
	require.Eventually(t, func() bool {
		_, err := os.Stat(socketPath)
		return err == nil
	}, 5*time.Second, 10*time.Millisecond)

	require.NoError(t, startPlugin(logrus.WithField("component", "test"), srv))

	require.Eventually(t, func() bool {
		for _, p := range srv.Registry.List() {
			if p.Name == cmdDockerPass && p.Client != nil && p.Version != "" {
				return true
			}
		}
		return false
	}, 15*time.Second, 50*time.Millisecond, "plugin did not register with the daemon")
}
