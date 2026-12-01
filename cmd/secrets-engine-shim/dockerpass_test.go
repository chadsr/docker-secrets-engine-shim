package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/chadsr/docker-secrets-engine-shim/internal/credstore/fakehelper"
	"github.com/chadsr/docker-secrets-engine-shim/internal/daemon"
)

func TestCheckDaemonPeer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "daemon.sock")
	l, err := net.Listen("unix", path)
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })

	uid := uint32(os.Getuid())
	require.NoError(t, checkDaemonPeer(context.Background(), path, uid))
	assert.ErrorIs(t, checkDaemonPeer(context.Background(), path, uid+1), daemon.ErrUntrustedPeer)

	missing := filepath.Join(t.TempDir(), "missing.sock")
	assert.NoError(t, checkDaemonPeer(context.Background(), missing, uid), "nobody listening is for the SDK to report")
}

// TestDockerPassStoreCommandsMatchOfficial pins the output of the store-only commands.
// Daemon-dependent commands are left out: they would reach the real daemon.
func TestDockerPassStoreCommandsMatchOfficial(t *testing.T) {
	// Both the CLI and the fake helper are this test binary, re-exec'd.
	testBin, err := os.Executable()
	require.NoError(t, err)
	bin := filepath.Join(t.TempDir(), "bin")
	require.NoError(t, os.MkdirAll(bin, 0o700))
	require.NoError(t, os.Symlink(testBin, filepath.Join(bin, "docker-credential-fake")))

	home := t.TempDir()
	dockerConfig := filepath.Join(home, "docker")
	require.NoError(t, os.MkdirAll(dockerConfig, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dockerConfig, "config.json"), []byte(`{"credsStore":"fake"}`), 0o600))
	fakeState := filepath.Join(home, "fake.json")
	require.NoError(t, os.WriteFile(fakeState, []byte("{}"), 0o600))
	// Keep the CLI off the real Docker config and helpers.
	env := append(fakehelper.RuntimeEnv(t),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"HOME="+home, "DOCKER_CONFIG="+dockerConfig, "FAKE_HELPER_STATE="+fakeState,
	)

	type step struct {
		name       string
		args       []string
		stdin      string
		absent     string // ID that must not be in the store first: rm only skips the daemon while it is missing
		rc         int
		out        string   // exact stdout
		outHas     string   // substring of stdout, for output that embeds build info
		outWithout []string // none of these in stdout
		err        string   // exact stderr
	}
	// Steps share one store and run in order.
	steps := []step{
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
		{name: "version", args: []string{"version"}, rc: 0, outHas: "Version: "},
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
			outWithout: []string{"keychain"},
		},
	}

	for _, st := range steps {
		t.Run(st.name, func(t *testing.T) {
			if st.absent != "" {
				state, err := os.ReadFile(fakeState)
				require.NoError(t, err)
				require.NotContains(t, string(state), "docker-pass://"+st.absent)
			}
			cmd := exec.Command(testBin, st.args...)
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
