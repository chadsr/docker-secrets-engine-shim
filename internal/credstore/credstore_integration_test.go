//go:build integration

package credstore

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/docker/docker-credential-helpers/client"
	"github.com/docker/docker-credential-helpers/credentials"
	passhelper "github.com/docker/docker-credential-helpers/pass"
	"github.com/docker/docker-credential-helpers/secretservice"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pass "github.com/docker/secrets-engine/plugins/pass/store"
	"github.com/docker/secrets-engine/secrets"

	"github.com/chadsr/docker-secrets-engine-shim/internal/credstore/fakehelper"
)

// The helpers' mains are just credentials.Serve(x{}), so this binary can stand in for them.
func init() {
	realHelpers["pass"] = passhelper.Pass{}
	realHelpers["secretservice"] = secretservice.Secretservice{}
}

// backend is one real credential helper and the environment it runs with.
type backend struct {
	t      *testing.T
	name   string
	helper string
	env    []string // allowlist: no child process ever sees the user's real stores
	store  secrets.Store
}

// newWithEnv runs the helper with the given environment, so tests can keep a real helper off the user's stores.
func newWithEnv(helper string, env []string) secrets.Store {
	return &credStore{helper: helper, env: env}
}

// TestBackendConformance runs the SDK's store contract against the real helpers.
func TestBackendConformance(t *testing.T) {
	for _, name := range []string{"pass", "secretservice"} {
		t.Run(name, func(t *testing.T) {
			conformance(t, newBackend(t, name))
		})
	}
}

func newBackend(t *testing.T, name string) *backend {
	t.Helper()
	if name == "pass" {
		needTools(t, "pass", "gpg", "gpgconf")
	} else {
		needTools(t, "dbus-daemon", "gnome-keyring-daemon")
	}

	home := t.TempDir()
	b := &backend{
		t: t, name: name,
		env: append(fakehelper.RuntimeEnv(t), "HOME="+home, "PATH="+os.Getenv("PATH"), testHelperEnv+"="+name),
	}
	b.helper = testBin
	if name == "pass" {
		b.setupPass(home)
	} else {
		b.setupSecretservice(home)
	}
	// The store takes the final environment: the secretservice backend adds its bus address during setup.
	b.store = newWithEnv(b.helper, b.env)
	b.waitReady()
	return b
}

// needTools skips locally when a backend's tools are missing, but fails on CI.
func needTools(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		if _, err := exec.LookPath(name); err != nil {
			if os.Getenv("CI") != "" {
				t.Fatalf("%s is required: %v", name, err)
			}
			t.Skipf("%s not installed", name)
		}
	}
}

// rawProgram runs the helper with only the backend's allowlisted environment, bypassing the store.
func (b *backend) rawProgram(args ...string) client.Program {
	cmd := helperCommand(b.t.Context(), b.helper, args)
	cmd.Env = b.env
	cmd.Stderr = os.Stderr
	return shellProgram{cmd}
}

// run executes a backend tool with the allowlisted environment and returns its output.
func (b *backend) run(name string, args ...string) string {
	b.t.Helper()
	cmd := helperCommand(b.t.Context(), name, args)
	cmd.Env = b.env
	out, err := cmd.CombinedOutput()
	require.NoError(b.t, err, "%s %s:\n%s", name, strings.Join(args, " "), out)
	return string(out)
}

func (b *backend) setupPass(home string) {
	t := b.t
	gnupg := filepath.Join(home, "gnupg")
	require.NoError(t, os.MkdirAll(gnupg, 0o700))
	b.env = append(b.env, "GNUPGHOME="+gnupg, "PASSWORD_STORE_DIR="+filepath.Join(home, "password-store"))

	// Refuse to touch anything unless GnuPG resolves to the temporary home.
	got, err := filepath.EvalSymlinks(strings.TrimSpace(b.run("gpgconf", "--list-dirs", "homedir")))
	require.NoError(t, err)
	want, err := filepath.EvalSymlinks(gnupg)
	require.NoError(t, err)
	require.Equal(t, want, got)

	// gpg-agent outlives the test, and t.Context() is canceled by cleanup time.
	t.Cleanup(func() {
		cmd := exec.Command("gpgconf", "--kill", "all")
		cmd.Env = b.env
		_ = cmd.Run()
	})

	b.run("gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "",
		"--quick-generate-key", "shim-test@example.invalid", "default", "default", "never")
	b.run("pass", "init", fingerprint(b.run("gpg", "--batch", "--list-secret-keys", "--with-colons")))
}

func fingerprint(listSecretKeys string) string {
	for _, line := range strings.Split(listSecretKeys, "\n") {
		if strings.HasPrefix(line, "fpr:") {
			return strings.Split(line, ":")[9]
		}
	}
	return ""
}

// sessionBusConf is a session bus with nothing to activate: a call before the keyring owns its name
// must fail, not start a second one that never gets the unlock password.
const sessionBusConf = `<busconfig>
	<type>session</type>
	<listen>unix:tmpdir=/tmp</listen>
	<auth>EXTERNAL</auth>
	<policy context="default">
		<allow send_destination="*"/>
		<allow receive_sender="*"/>
		<allow own="*"/>
	</policy>
</busconfig>
`

func (b *backend) setupSecretservice(home string) {
	t := b.t
	b.env = append(b.env, "XDG_DATA_HOME="+filepath.Join(home, ".local", "share"))

	conf := filepath.Join(home, "bus.conf")
	require.NoError(t, os.WriteFile(conf, []byte(sessionBusConf), 0o600))
	busArgs := []string{"--config-file=" + conf, "--nofork", "--nopidfile", "--print-address"}
	bus := helperCommand(t.Context(), "dbus-daemon", busArgs)
	bus.Env = b.env
	bus.Stderr = os.Stderr
	stdout, err := bus.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, bus.Start())
	lines := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdout).ReadString('\n')
		lines <- line
	}()
	var address string
	select {
	case address = <-lines:
	case <-time.After(5 * time.Second):
		t.Fatalf("dbus-daemon printed no bus address")
	}
	require.True(t, strings.HasPrefix(address, "unix:"), "unexpected bus address %q", address)
	// Set first, so no child falls back to the user's session bus.
	b.env = append(b.env, "DBUS_SESSION_BUS_ADDRESS="+strings.TrimSpace(address))

	// gnome-keyring < 51 doesn't export a keyring --unlock creates; a restart does.
	first := b.startKeyring()
	b.waitReady()
	require.NoError(t, first.Process.Kill())
	_ = first.Wait()
	b.startKeyring()
	b.waitReady()
}

func (b *backend) startKeyring() *exec.Cmd {
	t := b.t
	keyring := exec.CommandContext(t.Context(), "gnome-keyring-daemon", "--foreground", "--unlock", "--components=secrets")
	keyring.Env = b.env
	keyring.Stderr = os.Stderr
	keyring.Stdin = strings.NewReader("unlock-pw\n")
	require.NoError(t, keyring.Start())
	return keyring
}

// waitReady polls until the helper answers, then checks the private store is empty.
// It builds its own store: during setup b.store does not exist yet.
func (b *backend) waitReady() {
	t := b.t
	store := newWithEnv(b.helper, b.env)
	deadline := time.Now().Add(10 * time.Second)
	for {
		meta, err := store.GetAllMetadata(t.Context())
		if err == nil {
			require.Empty(t, meta, "helper store is not empty")
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s helper not ready: %v", b.name, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func conformance(t *testing.T, b *backend) {
	ctx := context.Background()
	id := mustID
	get := func(t *testing.T, s string) string {
		got, err := b.store.Get(ctx, mustID(t, s))
		require.NoError(t, err, "ID %q", s)
		return mustValue(t, got)
	}
	// entriesFor counts helper entries that map back to the secret ID.
	entriesFor := func(t *testing.T, s string) int {
		list, err := client.List(b.rawProgram)
		require.NoError(t, err)
		n := 0
		for key := range list {
			if got, err := keyToID(key); err == nil && got.String() == s {
				n++
			}
		}
		return n
	}

	t.Run("FilterEmpty/GetAllMetadataEmpty", func(t *testing.T) {
		filtered, err := b.store.Filter(ctx, secrets.MustParsePattern("**"))
		require.NoError(t, err)
		require.NotNil(t, filtered)
		assert.Empty(t, filtered)
		meta, err := b.store.GetAllMetadata(ctx)
		require.NoError(t, err)
		require.NotNil(t, meta)
		assert.Empty(t, meta)
	})

	t.Run("RoundTrip", func(t *testing.T) {
		for _, s := range []string{
			"top", "db/pass", "a/b/c", "localhost:5000/token", "a/..", "dash/-x", "My.Secret_v1.2",
			strings.Repeat("a", 150),
		} {
			for _, v := range []string{"s3cr3t", "héllo 🐳 <&> \"\\", "l1\nl2", strings.Repeat("v", 4096)} {
				require.NoError(t, b.store.Save(ctx, id(t, s), pass.NewPassValue([]byte(v))))
				assert.Equal(t, v, get(t, s), "ID %q", s)
			}
		}
	})

	t.Run("SaveAndUpsertRejectInvalidSecret", func(t *testing.T) {
		require.NoError(t, b.store.Save(ctx, id(t, "empty"), pass.NewPassValue([]byte("kept"))))
		assert.ErrorIs(t, b.store.Save(ctx, id(t, "empty"), pass.NewPassValue(nil)), secrets.ErrEmptySecret)
		assert.ErrorIs(t, b.store.Upsert(ctx, id(t, "empty"), pass.NewPassValue(nil)), secrets.ErrEmptySecret)
		// JSON would corrupt one, a keyring would truncate the other: helpers cannot store raw bytes.
		assert.Error(t, b.store.Save(ctx, id(t, "empty"), pass.NewPassValue([]byte("\xff"))))
		assert.Error(t, b.store.Save(ctx, id(t, "empty"), pass.NewPassValue([]byte("a\x00b"))))
		assert.Equal(t, "kept", get(t, "empty"))
	})

	t.Run("UpsertOverwrites/SaveOverwrites", func(t *testing.T) {
		require.NoError(t, b.store.Save(ctx, id(t, "up"), pass.NewPassValue([]byte("v1"))))
		require.NoError(t, b.store.Upsert(ctx, id(t, "up"), pass.NewPassValue([]byte("v2"))))
		assert.Equal(t, "v2", get(t, "up"))
		require.NoError(t, b.store.Save(ctx, id(t, "up"), pass.NewPassValue([]byte("v3"))))
		assert.Equal(t, "v3", get(t, "up"))
		assert.Equal(t, 1, entriesFor(t, "up"))
	})

	t.Run("DockerLoginEntryUntouched", func(t *testing.T) {
		seed := func(key, username string) {
			require.NoError(t, client.Store(b.rawProgram, &credentials.Credentials{
				ServerURL: key, Username: username, Secret: "login-secret",
			}))
		}
		seed(hubLoginKey, "bob")
		// A login for a host literally named docker-pass.
		seed("docker-pass:5000", "carol")
		require.NoError(t, b.store.Save(ctx, id(t, "index.docker.io/v1"), pass.NewPassValue([]byte("token"))))
		assert.Equal(t, "token", get(t, "index.docker.io/v1"))

		cred, err := client.Get(b.rawProgram, hubLoginKey)
		require.NoError(t, err)
		assert.Equal(t, "bob", cred.Username)
		assert.Equal(t, "login-secret", cred.Secret)

		_, err = b.store.Get(ctx, id(t, "5000"))
		assert.ErrorIs(t, err, secrets.ErrNotFound)
		assert.NoError(t, b.store.Delete(ctx, id(t, "5000")))
		cred, err = client.Get(b.rawProgram, "docker-pass:5000")
		require.NoError(t, err)
		assert.Equal(t, "carol", cred.Username)
		assert.Equal(t, "login-secret", cred.Secret)
	})

	t.Run("OversizedWriteKeepsExistingSecret", func(t *testing.T) {
		// Helpers reject ~64 KiB input: the write must fail and leave the old value.
		require.NoError(t, b.store.Save(ctx, id(t, "big"), pass.NewPassValue([]byte("old"))))
		assert.Error(t, b.store.Save(ctx, id(t, "big"), pass.NewPassValue([]byte(strings.Repeat("a", 70_000)))))
		assert.Equal(t, "old", get(t, "big"))
	})

	t.Run("GetMissing", func(t *testing.T) {
		_, err := b.store.Get(ctx, id(t, "nope"))
		assert.Equal(t, "secret not found", err.Error())
		assert.ErrorIs(t, err, secrets.ErrNotFound)
	})

	t.Run("DeleteMissing/DeleteExisting", func(t *testing.T) {
		assert.NoError(t, b.store.Delete(ctx, id(t, "nope")))
		require.NoError(t, b.store.Save(ctx, id(t, "del"), pass.NewPassValue([]byte("v"))))
		require.NoError(t, b.store.Delete(ctx, id(t, "del")))
		_, err := b.store.Get(ctx, id(t, "del"))
		assert.ErrorIs(t, err, secrets.ErrNotFound)
	})

	t.Run("FilterAndList", func(t *testing.T) {
		ids := []string{"top", "db/pass", "a/..", "index.docker.io/v1", "up", "empty", "big"}
		for _, s := range ids {
			require.NoError(t, b.store.Save(ctx, id(t, s), pass.NewPassValue([]byte("v"))))
		}
		// None of these may surface as secrets.
		for _, key := range []string{"https://registry.example.com", "registry.example.com", "https://foo.example.com?x=1"} {
			require.NoError(t, client.Store(b.rawProgram, &credentials.Credentials{
				ServerURL: key, Username: "bob", Secret: "login-secret",
			}))
		}
		all, err := b.store.GetAllMetadata(ctx)
		require.NoError(t, err)
		for _, want := range ids {
			assert.Contains(t, all, mustID(t, want))
		}
		for _, unwanted := range []string{"registry.example.com", "5000"} {
			assert.NotContains(t, all, mustID(t, unwanted))
		}
		db, err := b.store.Filter(ctx, secrets.MustParsePattern("db/*"))
		require.NoError(t, err)
		require.Len(t, db, 1)
		assert.Equal(t, "v", mustValue(t, db[mustID(t, "db/pass")]))
	})

	// Helper limits, pinned so a change is deliberate.
	t.Run("KnownLimits", func(t *testing.T) {
		if b.name == "pass" {
			require.NoError(t, b.store.Save(ctx, id(t, "trim"), pass.NewPassValue([]byte("l1\n\r"))))
			assert.Equal(t, "l1", get(t, "trim"), "docker-credential-pass trims trailing newlines")
			assert.Error(t, b.store.Save(ctx, id(t, strings.Repeat("a", 200)), pass.NewPassValue([]byte("v"))),
				"the base64 entry name exceeds the filename limit")
		}
	})
}
