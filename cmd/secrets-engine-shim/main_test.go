package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/chadsr/docker-secrets-engine-shim/internal/credstore/fakehelper"
	"github.com/chadsr/docker-secrets-engine-shim/internal/daemon"
)

// Re-exec'd children are this binary, told apart by argv[0].
const (
	testDockerPass = "docker-pass"            // argv[0] when re-exec'd as the CLI, see dockerpass_test.go
	testFakeHelper = "docker-credential-fake" // argv[0] when symlinked on PATH as the fake credential helper

	// testPluginLifetimeMS makes a re-exec'd plugin exit after that long, see TestPluginExitIsReported.
	testPluginLifetimeMS = "TEST_PLUGIN_LIFETIME_MS"
)

func TestMain(m *testing.M) {
	switch filepath.Base(os.Args[0]) {
	case testFakeHelper:
		os.Exit(fakehelper.Run())
	case testDockerPass:
		if ms, _ := strconv.Atoi(os.Getenv(testPluginLifetimeMS)); ms > 0 {
			go func() {
				time.Sleep(time.Duration(ms) * time.Millisecond)
				os.Exit(1)
			}()
		}
		runDockerPass()
		return
	}
	os.Exit(m.Run())
}

// Checked without running: a misnamed copy must not start a daemon.
func TestDispatch(t *testing.T) {
	for name, want := range map[string]func(){
		"docker-pass": runDockerPass, "pass": runDockerPass,
		"10-secrets-engine": runNRIPlugin, "docker-secrets-engine-shim": runDaemon,
	} {
		assert.Equal(t, reflect.ValueOf(want).Pointer(), reflect.ValueOf(dispatch(name)).Pointer(), name)
	}
	assert.Nil(t, dispatch("bogus-name"))
}

// startTestPlugin launches the plugin against a throwaway daemon and waits for its registration.
func startTestPlugin(t *testing.T) (*daemon.Server, *exec.Cmd, <-chan error) {
	t.Helper()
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

	plugin, ended, err := startPlugin(logrus.WithField("component", "test"), srv)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		for _, p := range srv.Registry.List() {
			if p.Name == cmdDockerPass && p.Client != nil && p.Version != "" {
				return true
			}
		}
		return false
	}, 15*time.Second, 50*time.Millisecond, "plugin did not register with the daemon")
	return srv, plugin, ended
}

// Exercises the launch wiring an SDK upgrade can silently break:
// fd passing, PluginConfigFromEngine, yamux registration.
func TestStartPluginHandshake(t *testing.T) {
	startTestPlugin(t)
}

// A dead plugin is reported, so the daemon exits instead of answering not-found.
func TestPluginExitIsReported(t *testing.T) {
	t.Setenv(testPluginLifetimeMS, "2000")
	_, _, ended := startTestPlugin(t)

	select {
	case err := <-ended:
		require.EqualError(t, err, "docker-pass plugin stopped")
	case <-time.After(15 * time.Second):
		t.Fatal("plugin exit was not reported")
	}
}

// The plugin has no signal handler, so a stop kills it by signal: that end is a clean stop.
func TestPluginSignaledIsAStop(t *testing.T) {
	_, plugin, ended := startTestPlugin(t)
	require.NoError(t, plugin.Process.Signal(syscall.SIGTERM))

	select {
	case err := <-ended:
		assert.NoError(t, err)
	case <-time.After(15 * time.Second):
		t.Fatal("plugin exit was not reported")
	}
}
