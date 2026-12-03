package credstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/docker/docker-credential-helpers/credentials"

	pass "github.com/docker/secrets-engine/plugins/pass/store"
	"github.com/docker/secrets-engine/secrets"

	"github.com/chadsr/docker-secrets-engine-shim/internal/credstore/fakehelper"
)

// testHelperEnv names the helper this test binary acts as when re-exec'd: "fake" or a key in realHelpers.
const testHelperEnv = "CREDSTORE_TEST_HELPER"

var (
	testBin     string
	realHelpers = map[string]credentials.Helper{}
)

// TestMain doubles as the helper process, so tests need no `go build`.
func TestMain(m *testing.M) {
	var err error
	if testBin, err = os.Executable(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	switch name := os.Getenv(testHelperEnv); {
	case name == "fake":
		os.Exit(fakehelper.Run())
	case realHelpers[name] != nil:
		credentials.Serve(realHelpers[name])
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// newTestStore returns an empty storeWithState; neither is parallel-safe.
func newTestStore(t *testing.T) secrets.Store {
	t.Helper()
	return storeWithState(t, nil)
}

// storeWithState seeds the fake helper with entries keyed by server URL; FAKE_HELPER_STATE is process-wide.
func storeWithState(t *testing.T, entries map[string]map[string]string) secrets.Store {
	t.Helper()
	if entries == nil {
		entries = map[string]map[string]string{}
	}
	stateFile := filepath.Join(t.TempDir(), "state.json")
	seed, err := json.Marshal(entries)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(stateFile, seed, 0o600))
	t.Setenv("FAKE_HELPER_STATE", stateFile)
	// The helper is this test binary, re-exec'd.
	t.Setenv(testHelperEnv, "fake")
	t.Setenv("GORACE", fakehelper.FastExit)
	return New(testBin)
}

// fakeState returns what the fake helper has stored, keyed by server URL.
func fakeState(t *testing.T) map[string]struct{ Username, Secret string } {
	t.Helper()
	entries := map[string]struct{ Username, Secret string }{}
	require.NoError(t, json.Unmarshal(readState(t), &entries))
	return entries
}

// readState reads the state file through its directory, as the helper does.
func readState(t *testing.T) []byte {
	t.Helper()
	state := os.Getenv("FAKE_HELPER_STATE")
	root, err := os.OpenRoot(filepath.Dir(state))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, root.Close()) })
	data, err := root.ReadFile(filepath.Base(state))
	require.NoError(t, err)
	return data
}

func mustID(t *testing.T, s string) secrets.ID {
	t.Helper()
	id, err := secrets.ParseID(s)
	require.NoError(t, err)
	return id
}

func mustValue(t *testing.T, s secrets.Secret) string {
	t.Helper()
	val, err := s.Marshal()
	require.NoError(t, err)
	return string(val)
}

func TestNewFromConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DOCKER_CONFIG", dir)
	configFile := filepath.Join(dir, "config.json")
	configured := func(s secrets.Store) (string, error) { return s.(*credStore).configured() }

	_, err := configured(NewFromConfig(""))
	assert.ErrorContains(t, err, "no credential helper configured", "no config file")

	require.NoError(t, os.WriteFile(configFile, []byte("{"), 0o600))
	_, err = configured(NewFromConfig(""))
	assert.ErrorContains(t, err, "loading docker config")

	for _, cfg := range []string{`{}`, `{"credsStore":""}`} {
		require.NoError(t, os.WriteFile(configFile, []byte(cfg), 0o600))
		_, err = configured(NewFromConfig(""))
		assert.ErrorContains(t, err, "no credential helper configured", cfg)
	}

	require.NoError(t, os.WriteFile(configFile, []byte(`{"credsStore":"pass"}`), 0o600))
	helper, err := configured(NewFromConfig(""))
	require.NoError(t, err)
	assert.Equal(t, "docker-credential-pass", helper)

	// A daemon keeps its store for its lifetime: a helper changed after its start applies without a restart.
	s := NewFromConfig("")
	require.NoError(t, os.WriteFile(configFile, []byte(`{"credsStore":"secretservice"}`), 0o600))
	helper, err = configured(s)
	require.NoError(t, err)
	assert.Equal(t, "docker-credential-secretservice", helper)

	// A directory can be named: --config.
	other := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(other, "config.json"), []byte(`{"credsStore":"pass"}`), 0o600))
	helper, err = configured(NewFromConfig(other))
	require.NoError(t, err)
	assert.Equal(t, "docker-credential-pass", helper)
}

func TestSaveAndGet(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	id := mustID(t, "db/pass")
	require.NoError(t, s.Save(ctx, id, pass.NewPassValue([]byte("s3cr3t"))))

	got, err := s.Get(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "s3cr3t", mustValue(t, got))
	// The ID must never reach the username: docker-credential-pass turns it into a nested path.
	assert.Equal(t,
		map[string]struct{ Username, Secret string }{"docker-pass://db/pass": {"docker-pass-cli", "s3cr3t"}},
		fakeState(t))
	// A value read from the store must round-trip.
	assert.NoError(t, s.Upsert(ctx, id, got))
}

func TestUpsertOverwrites(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	id := mustID(t, "db/pass")
	require.NoError(t, s.Save(ctx, id, pass.NewPassValue([]byte("old"))))
	require.NoError(t, s.Upsert(ctx, id, pass.NewPassValue([]byte("new"))))

	got, err := s.Get(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "new", mustValue(t, got))
}

func TestSaveRejectsEmptySecret(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	id := mustID(t, "db/pass")

	require.NoError(t, s.Save(ctx, id, pass.NewPassValue([]byte("kept"))))
	assert.ErrorIs(t, s.Save(ctx, id, pass.NewPassValue(nil)), secrets.ErrEmptySecret)
	assert.ErrorIs(t, s.Upsert(ctx, id, pass.NewPassValue(nil)), secrets.ErrEmptySecret)

	got, err := s.Get(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "kept", mustValue(t, got), "a rejected write must keep the existing secret")
}

func TestSaveRejectsWhitespaceOnlySecret(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	id := mustID(t, "db/pass")

	// docker-credential-pass trims trailing newlines and would store these as empty.
	for _, raw := range [][]byte{[]byte("\n"), []byte("\r\n")} {
		assert.ErrorIs(t, s.Save(ctx, id, pass.NewPassValue(raw)), secrets.ErrEmptySecret, "%q", raw)
	}
	assert.Empty(t, fakeState(t))
}

func TestSaveRejectsMetadata(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	secret := pass.NewPassValue([]byte("v"))
	require.NoError(t, secret.SetMetadata(map[string]string{"k": "v"}))

	// Credential helpers have nowhere to put metadata; dropping it would silently lose data.
	assert.ErrorContains(t, s.Save(ctx, mustID(t, "db/pass"), secret), "metadata is not supported")
	assert.ErrorContains(t, s.Upsert(ctx, mustID(t, "db/pass"), secret), "metadata is not supported")
	assert.Empty(t, fakeState(t))
}

func TestSaveRejectsBytesHelpersCannotStore(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	// The helper protocol is JSON, which would silently turn the value into U+FFFD; keyrings stop at NUL.
	for _, raw := range [][]byte{[]byte("a\xffb"), []byte("a\x00b")} {
		value := pass.NewPassValue(raw)
		assert.ErrorContains(t, s.Save(ctx, mustID(t, "db/pass"), value), "valid UTF-8 without NUL", "%q", raw)
		assert.ErrorContains(t, s.Upsert(ctx, mustID(t, "db/pass"), value), "valid UTF-8 without NUL", "%q", raw)
	}
	assert.Empty(t, fakeState(t))
}

func TestGetMissingIsNotFound(t *testing.T) {
	s := newTestStore(t)

	_, err := s.Get(context.Background(), mustID(t, "nope"))
	// `docker pass get` prints the error text verbatim: it must stay "secret not found".
	assert.Equal(t, "secret not found", err.Error())
	assert.ErrorIs(t, err, secrets.ErrNotFound)
}

func TestDelete(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	id := mustID(t, "db/pass")
	require.NoError(t, s.Save(ctx, id, pass.NewPassValue([]byte("s3cr3t"))))
	require.NoError(t, s.Delete(ctx, id))

	_, err := s.Get(ctx, id)
	assert.ErrorIs(t, err, secrets.ErrNotFound)
}

func TestDeleteMissingIsNoOp(t *testing.T) {
	ctx := context.Background()
	t.Setenv("FAKE_HELPER_ERASE_MISSING", "1") // docker-credential-pass errors on a missing entry
	s := newTestStore(t)

	assert.NoError(t, s.Delete(ctx, mustID(t, "nope")))
}

func TestDeleteReturnsHelperError(t *testing.T) {
	s := New("/nonexistent")

	// Anything but "missing" must surface: deleting must never look like it worked.
	assert.ErrorContains(t, s.Delete(context.Background(), mustID(t, "nope")), "error erasing credentials")
}

func TestDeleteReturnsEraseError(t *testing.T) {
	ctx := context.Background()
	id := mustID(t, "db/a")
	s := newTestStore(t)
	require.NoError(t, s.Save(ctx, id, pass.NewPassValue([]byte("v"))))
	t.Setenv("FAKE_HELPER_ERASE_FAIL", "docker-pass://db/a")

	// The entry still exists, so this is a real failure and not a missing secret.
	assert.ErrorContains(t, s.Delete(ctx, id), "error erasing credentials")
}

func TestFilterReturnsGetFailure(t *testing.T) {
	ctx := context.Background()
	t.Setenv("FAKE_HELPER_GET_FAIL", "docker-pass://db/a")
	s := newTestStore(t)
	for _, id := range []string{"db/a", "db/b"} {
		require.NoError(t, s.Save(ctx, mustID(t, id), pass.NewPassValue([]byte("v"))))
	}

	// Skipping the entry would surface as "secret not found" and hide the failure.
	result, err := s.Filter(ctx, secrets.MustParsePattern("db/*"))
	want := "get secret \"db/a\": error getting credentials - err: exit status 1, out: `simulated failure`"
	require.EqualError(t, err, want)
	assert.Nil(t, result)
}

func TestGetError(t *testing.T) {
	// A reply can hold the secret; other output is the reason for failing.
	err := errors.New("error getting credentials - err: signal: terminated, out: `{\"Secret\":\"s3cr3t\"}`")
	assert.EqualError(t, getError(err), "error getting credentials - err: signal: terminated")

	plain := errors.New("error getting credentials - err: exit status 1, out: locked")
	assert.Same(t, plain, getError(plain))
}

func TestHelperOutputStaysOutOfErrorsAndLogs(t *testing.T) {
	ctx := context.Background()
	t.Setenv("FAKE_HELPER_GET_DIE_AFTER", "1")
	s := newTestStore(t)
	id := mustID(t, "db/a")
	require.NoError(t, s.Save(ctx, id, pass.NewPassValue([]byte("s3cr3t"))))
	var logs bytes.Buffer
	logger.Logger.SetOutput(&logs)
	logger.Logger.SetLevel(logrus.DebugLevel)
	t.Cleanup(func() {
		logger.Logger.SetOutput(os.Stderr)
		logger.Logger.SetLevel(logrus.InfoLevel)
	})

	// The helper wrote its reply and then died: the reply holds the secret and must not travel further.
	_, err := s.Get(ctx, id)
	assert.ErrorContains(t, err, "error getting credentials")
	_, err = s.Filter(ctx, secrets.MustParsePattern("db/*"))
	assert.ErrorContains(t, err, "error getting credentials")
	assert.NotContains(t, err.Error(), "s3cr3t")
	assert.NotContains(t, logs.String(), "s3cr3t")
}

// A child the helper left behind must not keep the call waiting.
func TestCancelledContextEndsHelper(t *testing.T) {
	t.Setenv("FAKE_HELPER_SLEEP_MS", "5000")
	t.Setenv("FAKE_HELPER_CHILD_SLEEP_MS", "5000")
	s := newTestStore(t)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := s.Get(ctx, mustID(t, "db/a"))
	assert.ErrorContains(t, err, "error getting credentials")
	assert.Less(t, time.Since(start), 2*time.Second, "the helper must not outlive the request")
}

func TestFilter(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	for id, val := range map[string]string{
		"db/a":    "1",
		"db/b":    "2",
		"other/x": "3",
		"top":     "4",
	} {
		require.NoError(t, s.Save(ctx, mustID(t, id), pass.NewPassValue([]byte(val))))
	}

	result, err := s.Filter(ctx, secrets.MustParsePattern("db/*"))
	require.NoError(t, err)
	require.Len(t, result, 2)

	values := map[string]string{}
	for id, secret := range result {
		values[id.String()] = mustValue(t, secret)
	}
	assert.Equal(t, map[string]string{"db/a": "1", "db/b": "2"}, values)
}

func TestGetAllMetadata(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	for _, id := range []string{"db/a", "db/b", "other/x"} {
		require.NoError(t, s.Save(ctx, mustID(t, id), pass.NewPassValue([]byte("v-"+id))))
	}

	result, err := s.GetAllMetadata(ctx)
	require.NoError(t, err)
	ids := []string{}
	for id := range result {
		ids = append(ids, id.String())
	}
	assert.ElementsMatch(t, []string{"db/a", "db/b", "other/x"}, ids)
}

func TestSecretserviceKeyPrefix(t *testing.T) {
	ctx := context.Background()
	t.Setenv("FAKE_HELPER_PREFIX", "1")
	s := newTestStore(t)

	for _, id := range []string{"db/a", "db/b"} {
		require.NoError(t, s.Save(ctx, mustID(t, id), pass.NewPassValue([]byte("v-"+id))))
	}

	result, err := s.GetAllMetadata(ctx)
	require.NoError(t, err)
	assert.Len(t, result, 2)

	filtered, err := s.Filter(ctx, secrets.MustParsePattern("db/*"))
	require.NoError(t, err)
	assert.Len(t, filtered, 2)
}

const hubLoginKey = "https://index.docker.io/v1/"

func TestDockerLoginKeysAreIgnored(t *testing.T) {
	ctx := context.Background()
	s := storeWithState(t, map[string]map[string]string{
		hubLoginKey:            {"Username": "bob", "Secret": "login-secret"},
		"registry.example.com": {"Username": "alice", "Secret": "other-secret"},
		// A login for a host literally named docker-pass.
		"docker-pass:5000": {"Username": "carol", "Secret": "login-secret"},
	})

	// Registry logins are not secrets: listing or revealing them would leak credentials.
	filtered, err := s.Filter(ctx, secrets.MustParsePattern("**"))
	require.NoError(t, err)
	assert.Empty(t, filtered)
	meta, err := s.GetAllMetadata(ctx)
	require.NoError(t, err)
	assert.Empty(t, meta)

	_, err = s.Get(ctx, mustID(t, "index.docker.io/v1"))
	assert.ErrorIs(t, err, secrets.ErrNotFound)
	_, err = s.Get(ctx, mustID(t, "5000"))
	assert.ErrorIs(t, err, secrets.ErrNotFound)

	assert.NoError(t, s.Delete(ctx, mustID(t, "5000")))
	assert.Contains(t, fakeState(t), "docker-pass:5000")
}

func TestSetLeavesDockerLoginEntryAlone(t *testing.T) {
	ctx := context.Background()
	s := storeWithState(t, map[string]map[string]string{hubLoginKey: {"Username": "bob", "Secret": "login-secret"}})
	id := mustID(t, "index.docker.io/v1")

	require.NoError(t, s.Save(ctx, id, pass.NewPassValue([]byte("token"))))
	got, err := s.Get(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, "token", mustValue(t, got))

	// `docker push` must keep using the login, not the secret.
	assert.Equal(t, "bob", fakeState(t)[hubLoginKey].Username)
	assert.Equal(t, "login-secret", fakeState(t)[hubLoginKey].Secret)

	require.NoError(t, s.Delete(ctx, id))
	_, err = s.Get(ctx, id)
	assert.ErrorIs(t, err, secrets.ErrNotFound)
	assert.Contains(t, fakeState(t), hubLoginKey)
}

func TestColonIDsRoundTripUnchanged(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	// ":" is a valid ID rune: it must survive the docker-pass:// key unchanged.
	id := mustID(t, "localhost:5000/token")
	require.NoError(t, s.Save(ctx, id, pass.NewPassValue([]byte("v"))))

	filtered, err := s.Filter(ctx, secrets.MustParsePattern("**"))
	require.NoError(t, err)
	require.Contains(t, filtered, id)
}

func TestUnconfiguredStore(t *testing.T) {
	ctx := context.Background()
	s := New("")

	id := mustID(t, "db/pass")
	assert.ErrorContains(t, s.Save(ctx, id, pass.NewPassValue([]byte("x"))), "no credential helper configured")
	_, err := s.Get(ctx, id)
	assert.ErrorContains(t, err, "no credential helper configured")
	err = s.Delete(ctx, id)
	assert.ErrorContains(t, err, "no credential helper configured")
	_, err = s.GetAllMetadata(ctx)
	assert.ErrorContains(t, err, "no credential helper configured")
	_, err = s.Filter(ctx, secrets.MustParsePattern("**"))
	assert.ErrorContains(t, err, "no credential helper configured")
}
