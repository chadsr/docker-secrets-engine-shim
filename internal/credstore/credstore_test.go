package credstore

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/docker/cli/cli/config/configfile"
	"github.com/docker/docker-credential-helpers/client"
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

// newTestStore is an empty storeWithState; neither is parallel-safe.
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
	return New(client.NewShellProgramFuncWithEnv(testBin, &map[string]string{
		testHelperEnv: "fake", "GORACE": fakehelper.FastExit,
	}))
}

// fakeState returns what the fake helper has stored, keyed by server URL.
func fakeState(t *testing.T) map[string]struct{ Username, Secret string } {
	t.Helper()
	data, err := os.ReadFile(os.Getenv("FAKE_HELPER_STATE"))
	require.NoError(t, err)
	entries := map[string]struct{ Username, Secret string }{}
	require.NoError(t, json.Unmarshal(data, &entries))
	return entries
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

func TestProgramFuncFromConfig(t *testing.T) {
	assert.Nil(t, programFuncFromConfig(nil))

	empty := &configfile.ConfigFile{}
	assert.Nil(t, programFuncFromConfig(empty))

	configured := &configfile.ConfigFile{}
	configured.CredentialsStore = "pass"
	assert.NotNil(t, programFuncFromConfig(configured))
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
	// `docker pass get` prints the error text, so it must match upstream verbatim.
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
	s := New(client.NewShellProgramFunc("/nonexistent"))

	// Anything but "missing" must surface: deleting must never look like it worked.
	assert.ErrorContains(t, s.Delete(context.Background(), mustID(t, "nope")), "error erasing credentials")
}

func TestFilterWarnsOnGetFailure(t *testing.T) {
	ctx := context.Background()
	t.Setenv("FAKE_HELPER_GET_FAIL", "docker-pass://db/a")
	s := newTestStore(t)
	var logs bytes.Buffer
	logger.Logger.SetOutput(&logs)
	logger.Logger.SetLevel(logrus.WarnLevel)
	t.Cleanup(func() {
		logger.Logger.SetOutput(os.Stderr)
		logger.Logger.SetLevel(logrus.InfoLevel)
	})

	for _, id := range []string{"db/a", "db/b"} {
		require.NoError(t, s.Save(ctx, mustID(t, id), pass.NewPassValue([]byte("v"))))
	}

	result, err := s.Filter(ctx, secrets.MustParsePattern("db/*"))
	require.NoError(t, err)
	assert.Len(t, result, 1)
	assert.Contains(t, logs.String(), "level=warning")
	assert.Contains(t, logs.String(), "get failed")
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

	// ":" is a valid ID rune; URL normalization must not mangle scheme-less keys.
	id := mustID(t, "localhost:5000/token")
	require.NoError(t, s.Save(ctx, id, pass.NewPassValue([]byte("v"))))

	filtered, err := s.Filter(ctx, secrets.MustParsePattern("**"))
	require.NoError(t, err)
	require.Contains(t, filtered, id)
}

func TestUnconfiguredStore(t *testing.T) {
	ctx := context.Background()
	s := New(nil)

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
