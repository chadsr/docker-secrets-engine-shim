package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/docker/secrets-engine/plugins/pass/commands"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/chadsr/docker-secrets-engine-shim/internal/credstore/fakehelper"
	"github.com/chadsr/docker-secrets-engine-shim/internal/daemon"
)

func TestCheckDaemonPeer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.sock")
	l, err := net.Listen("unix", path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, l.Close()) })

	uid := daemon.OwnUID()
	require.NoError(t, checkDaemonPeer(context.Background(), path, uid))
	assert.ErrorIs(t, checkDaemonPeer(context.Background(), path, uid+1), daemon.ErrUntrustedPeer)

	missing := filepath.Join(t.TempDir(), "missing.sock")
	assert.NoError(t, checkDaemonPeer(context.Background(), missing, uid), "nobody listening is for the SDK to report")
}

// Every command that dials the daemon refuses a listener of another uid: a foreign one would learn secret names.
func TestPassCommandsCheckPeer(t *testing.T) {
	_, socketPath := testDaemon(t)
	root := newPassRoot(socketPath, daemon.OwnUID()+1)
	for _, name := range []string{"set", "get", "rm", "run"} {
		cmd, _, err := root.Find([]string{name})
		require.NoError(t, err)
		cmd.SetContext(t.Context())
		assert.ErrorIs(t, cmd.PreRunE(cmd, nil), daemon.ErrUntrustedPeer, name)
	}

	pm, err := pluginManagement(socketPath, daemon.OwnUID()+1)
	require.NoError(t, err)
	_, err = pm.ListPlugins(t.Context())
	assert.ErrorIs(t, err, daemon.ErrUntrustedPeer)
}

// The plugins commands reach only this test's daemon: ls lists the pass plugin, and enable and disable are refused.
func TestPluginsCommands(t *testing.T) {
	_, socketPath := testDaemon(t)
	root := newPassRoot(socketPath, daemon.OwnUID())
	var out bytes.Buffer
	root.SetOut(&out)

	root.SetArgs([]string{"plugins", "ls"})
	require.NoError(t, root.ExecuteContext(t.Context()))
	for _, args := range [][]string{{"plugins", "enable", cmdDockerPass}, {"plugins", "disable", cmdDockerPass}} {
		root.SetArgs(args)
		err := root.ExecuteContext(t.Context())
		assert.ErrorContains(t, err, "plugin not configurable", args[1])
	}
	assert.Equal(t, []string{cmdDockerPass, version, "RUN_STATUS_RUNNING", "**"}, strings.Fields(out.String()))
}

func TestExitCode(t *testing.T) {
	assert.Equal(t, 125, exitCode(flagError{errors.New("unknown flag: --bogus")}))
	assert.Equal(t, 3, exitCode(&commands.ExitCodeError{Code: 3}))
	assert.Equal(t, 1, exitCode(errors.New("resolving T: secret not found")))
}

// An interrupt outside `run` exits 128 + signal, printing nothing.
func TestPassInterrupted(t *testing.T) {
	env, _ := passTestEnv(t)
	testBin, err := os.Executable()
	require.NoError(t, err)

	cmd := passCommand(testBin, []string{"get", "a"})
	cmd.Args[0] = testDockerPass
	cmd.Env = append(env, "FAKE_HELPER_SLEEP_MS=5000")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Start())

	// The handler is in place before any command runs, so a started helper proves it.
	// Go forks from an arbitrary thread, so every thread's children file counts.
	children := fmt.Sprintf("/proc/%d/task/*/children", cmd.Process.Pid)
	require.Eventually(t, func() bool {
		files, _ := filepath.Glob(children)
		for _, f := range files {
			if pids, _ := os.ReadFile(filepath.Clean(f)); len(bytes.Fields(pids)) > 0 {
				return true
			}
		}
		return false
	}, 5*time.Second, 10*time.Millisecond)

	require.NoError(t, cmd.Process.Signal(syscall.SIGINT))
	var exit *exec.ExitError
	require.ErrorAs(t, cmd.Wait(), &exit)
	assert.Equal(t, 130, exit.ExitCode(), "stdout: %q stderr: %q", stdout.String(), stderr.String())
	assert.Empty(t, stdout.String())
	assert.Empty(t, stderr.String())
}

type passStep struct {
	name       string
	args       []string
	stdin      string
	absent     string // ID that must not be in the store first: rm only skips the daemon while it is missing
	rc         int
	out        string   // exact stdout
	outHas     string   // substring of stdout, for multi-line output
	outWithout []string // none of these in stdout
	err        string   // exact stderr
}

// passCommand builds the docker-pass command.
func passCommand(bin string, args []string) *exec.Cmd {
	cmd := exec.Command(bin)
	cmd.Args = append(cmd.Args, args...)
	return cmd
}

// runPassSteps re-execs this test binary as `docker-pass` with each step's arguments.
func runPassSteps(t *testing.T, env []string, steps []passStep) {
	t.Helper()
	testBin, err := os.Executable()
	require.NoError(t, err)

	for _, st := range steps {
		t.Run(st.name, func(t *testing.T) {
			if st.absent != "" {
				state, err := os.ReadFile(envValue(env, "FAKE_HELPER_STATE"))
				require.NoError(t, err)
				require.NotContains(t, string(state), "docker-pass://"+st.absent)
			}
			cmd := passCommand(testBin, st.args)
			cmd.Args[0] = testDockerPass // dispatch on argv[0], as the shipped multicall binary does
			cmd.Env = env
			cmd.Stdin = strings.NewReader(st.stdin)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr

			rc := 0
			if err := cmd.Run(); err != nil {
				var exit *exec.ExitError
				require.ErrorAs(t, err, &exit, "stdout: %q stderr: %q", stdout.String(), stderr.String())
				rc = exit.ExitCode()
			}

			assert.Equal(t, st.rc, rc, "stdout: %q stderr: %q", stdout.String(), stderr.String())
			if st.outHas != "" {
				assert.Contains(t, stdout.String(), st.outHas)
			} else {
				assert.Equal(t, st.out, stdout.String())
			}
			assert.Equal(t, st.err, stderr.String())
			for _, s := range st.outWithout {
				assert.NotContains(t, stdout.String(), s)
			}
		})
	}
}

func envValue(env []string, name string) string {
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, name+"="); ok {
			return v
		}
	}
	return ""
}

// passTestEnv is a home with a fake helper on PATH and a Docker config that names it.
func passTestEnv(t *testing.T) (env []string, dockerConfig string) {
	t.Helper()
	// Both the CLI and the fake helper are this test binary, re-exec'd.
	testBin, err := os.Executable()
	require.NoError(t, err)
	bin := filepath.Join(t.TempDir(), "bin")
	require.NoError(t, os.MkdirAll(bin, 0o700))
	require.NoError(t, os.Symlink(testBin, filepath.Join(bin, "docker-credential-fake")))

	home := t.TempDir()
	dockerConfig = filepath.Join(home, "docker")
	require.NoError(t, os.MkdirAll(dockerConfig, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dockerConfig, "config.json"), []byte(`{"credsStore":"fake"}`), 0o600))
	fakeState := filepath.Join(home, "fake.json")
	require.NoError(t, os.WriteFile(fakeState, []byte("{}"), 0o600))
	// Keep the CLI off the real Docker config and helpers.
	env = append(fakehelper.RuntimeEnv(t),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"HOME="+home, "DOCKER_CONFIG="+dockerConfig, "FAKE_HELPER_STATE="+fakeState,
	)
	return env, dockerConfig
}

// TestDockerPassStoreCommands pins the output of the store-only commands.
// Daemon-dependent commands are left out: they would send the real daemon requests.
func TestDockerPassStoreCommands(t *testing.T) {
	env, dockerConfig := passTestEnv(t)
	// Steps share one store and run in order.
	steps := []passStep{
		{name: "set", args: []string{"set", "a=b"}, rc: 0},
		{name: "get", args: []string{"get", "a"}, rc: 0, out: "ID: a\nValue: **********\n"},
		{name: "set overwrites without force", args: []string{"set", "a=c"}, rc: 0},
		{name: "set empty", args: []string{"set", "e="}, rc: 1, err: "secret value must not be empty\n"},
		// The helper protocol is JSON, which would corrupt such a value instead of failing.
		{
			name: "set invalid utf8", args: []string{"set", "u"}, stdin: "\xff", rc: 1,
			err: "secret value must be valid UTF-8 without NUL: credential helpers cannot store raw bytes\n",
		},
		{
			name: "set nul", args: []string{"set", "n"}, stdin: "a\x00b", rc: 1,
			err: "secret value must be valid UTF-8 without NUL: credential helpers cannot store raw bytes\n",
		},
		{name: "set empty stdin", args: []string{"set", "novalue"}, rc: 1, err: "secret value must not be empty\n"},
		{
			name: "set invalid id", args: []string{"set", "bad id=x"}, rc: 1,
			err: "invalid identifier: \"bad id\" must match ^[A-Za-z0-9._:-]+(?:/[A-Za-z0-9._:-]+)*$\n",
		},
		{name: "set colon id", args: []string{"set", "localhost:5000/x=v"}, rc: 0},
		{
			name: "get colon id", args: []string{"get", "localhost:5000/x"}, rc: 0,
			out: "ID: localhost:5000/x\nValue: **********\n",
		},
		{name: "get missing", args: []string{"get", "missing"}, rc: 1, err: "secret not found\n"},
		{name: "ls", args: []string{"ls"}, rc: 0, out: "a\nlocalhost:5000/x\n"},
		{
			name: "rm missing", args: []string{"rm", "missing"}, absent: "missing", rc: 1,
			out: "ERR: missing: secret not found\n", err: "missing: secret not found\n",
		},
		{name: "get without args", args: []string{"get"}, rc: 1, err: "accepts 1 arg(s), received 0\n"},
		{name: "set from stdin", args: []string{"set", "p1"}, stdin: "rawvalue", rc: 0},
		{name: "set from JSON stdin", args: []string{"set", "p2"}, stdin: `{"secret":"jsonval"}`, rc: 0},
		{name: "set from empty stdin", args: []string{"set", "p4"}, rc: 1, err: "secret value must not be empty\n"},
		{name: "set multiline from stdin", args: []string{"set", "p5"}, stdin: "line1\nline2\n", rc: 0},
		{name: "ls after", args: []string{"ls"}, rc: 0, out: "a\nlocalhost:5000/x\np1\np2\np5\n"},
		{name: "version", args: []string{"version"}, rc: 0, out: "Version: v0.0.0\nCommit: unknown\n"},
		// The docker CLI forwards its own options ahead of `pass`.
		{
			name: "docker options before pass",
			args: []string{
				"--config=" + dockerConfig, "-D", "-l", "debug", "-c", "x", "-H", "tcp://x", "--tls", "--tlsverify",
				"--tlscacert", "ca.pem", "--tlscert", "cert.pem", "--tlskey", "key.pem", "pass", "ls",
			},
			rc: 0, out: "a\nlocalhost:5000/x\np1\np2\np5\n",
		},
		{
			name: "unknown docker option", args: []string{"--bogus", "ls"}, rc: 125,
			err: "unknown flag: --bogus\n\nUsage:  docker pass\n\nRun 'docker pass --help' for more information\n",
		},
		{
			name: "help before pass", args: []string{"--help", "pass", "ls"}, rc: 0, outHas: "Usage:\n  docker pass ls",
		},
		// Behind `--`, an appended --help would be an argument to rm; the next step proves `a` survived.
		{
			name: "help before pass and --", args: []string{"--help", "pass", "rm", "--", "a"}, rc: 0,
			outHas: "Usage:\n  docker pass rm",
		},
		{name: "get after help", args: []string{"get", "a"}, rc: 0, out: "ID: a\nValue: **********\n"},
		{
			name: "completion", args: []string{"__complete", "pass", "l"}, rc: 0, outHas: "ls\t",
			err: "Completion ended with directive: ShellCompDirectiveNoFileComp\n",
		},
		{
			name: "plugin metadata", args: []string{"docker-cli-plugin-metadata"}, rc: 0,
			out: "{\"SchemaVersion\":\"0.1.0\",\"Vendor\":\"secrets-engine-shim\",\"Version\":\"v0.0.0\"," +
				"\"ShortDescription\":\"Docker Pass Secrets Manager Plugin (unofficial shim)\"}\n",
		},
		// Helpers cannot store metadata, so the shim rejects it.
		{
			name: "set with metadata flag", args: []string{"set", "a=b", "--metadata", "k=v"}, rc: 1,
			err: "metadata is not supported: credential helpers cannot store it\n",
		},
		{
			name: "set with JSON metadata", args: []string{"set", "p6"}, stdin: `{"secret":"v","metadata":{"k":"v"}}`, rc: 1,
			err: "metadata is not supported: credential helpers cannot store it\n",
		},
		// An unknown command prints the help; a flag error exits 125 with usage.
		{
			name: "unknown command", args: []string{"bogus"}, rc: 0,
			outHas: "Usage:\n  docker pass [flags]\n  docker pass [command]",
		},
		{
			name: "flag error", args: []string{"set", "-lead=x"}, rc: 125,
			err: "unknown shorthand flag: 'l' in -lead=x\n\nUsage:  docker pass set id[=value]\n\n" +
				"Run 'docker pass set --help' for more information\n",
		},
		{
			name: "flag error on root", args: []string{"--bogus"}, rc: 125,
			err: "unknown flag: --bogus\n\nUsage:  docker pass\n\nRun 'docker pass --help' for more information\n",
		},
		// The SDK's help text describes its keychain, binary values, metadata and Docker Desktop.
		{
			name: "set help", args: []string{"set", "--help"}, rc: 0, outHas: "Usage:",
			outWithout: []string{"metadata", "keychain", "binary"},
		},
		{
			name: "run help", args: []string{"run", "--help"}, rc: 0, outHas: "Usage:",
			outWithout: []string{"Docker Desktop", "```"},
		},
		{
			name: "help", args: []string{"--help"}, rc: 0, outHas: "Usage:",
			outWithout: []string{"keychain", "keystore"},
		},
	}

	runPassSteps(t, env, steps)
}

// `--config` selects the directory that names credsStore, as it does for the docker CLI.
func TestDockerPassConfigOption(t *testing.T) {
	env, dockerConfig := passTestEnv(t)
	noConfig := t.TempDir()
	for i, kv := range env {
		if strings.HasPrefix(kv, "DOCKER_CONFIG=") {
			env[i] = "DOCKER_CONFIG=" + noConfig
		}
	}

	steps := []passStep{
		{
			name: "config option", args: []string{"--config", dockerConfig, "set", "from-flag=v"}, rc: 0,
		},
		{
			name: "config env only", args: []string{"set", "from-env=v"}, rc: 1,
			err: "no credential helper configured: set credsStore in the Docker config\n",
		},
	}
	runPassSteps(t, env, steps)
}

// `--config` never becomes DOCKER_CONFIG, which `run`'s child would inherit.
func TestDockerArgsConfig(t *testing.T) {
	before, wasSet := os.LookupEnv("DOCKER_CONFIG")
	dir := t.TempDir()

	rest, configDir := dockerArgs([]string{"--config", dir, "pass", "ls"})

	assert.Equal(t, []string{"pass", "ls"}, rest)
	assert.Equal(t, dir, configDir)
	after, isSet := os.LookupEnv("DOCKER_CONFIG")
	assert.Equal(t, wasSet, isSet)
	assert.Equal(t, before, after)
}
