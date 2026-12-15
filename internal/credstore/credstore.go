// Package credstore stores shim secrets in a Docker credential helper.
package credstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/docker/cli/cli/config"
	"github.com/docker/docker-credential-helpers/client"
	"github.com/docker/docker-credential-helpers/credentials"
	"github.com/sirupsen/logrus"

	pass "github.com/docker/secrets-engine/plugins/pass/store"
	"github.com/docker/secrets-engine/secrets"
)

var logger = logrus.WithField("component", "credstore")

const (
	// entryPrefix separates shim entries from `docker login` credentials.
	// A scheme, since the helper stores logins as typed, like `docker-pass:5000`.
	entryPrefix = "docker-pass://"
	// Never a secret ID: helpers use it as a path segment.
	helperUsername = "docker-pass-cli"
)

type credStore struct {
	// Credential helper binary. Empty means unconfigured.
	helper string
	// fromConfig: the helper comes from the Docker config in dir.
	fromConfig bool
	dir        string
	// The helper runs with `env`. Nil inherits the parent's environment.
	env []string
}

var _ secrets.Store = &credStore{}

var errUnconfigured = errors.New("no credential helper configured: set credsStore in the Docker config")

// New returns a store served by helper. Empty means unconfigured.
func New(helper string) secrets.Store {
	return &credStore{helper: helper}
}

// NewFromConfig returns a store served by the `credsStore` helper in `dir`.
// Docker's default config applies when `dir` is empty.
// Read before each use: helper changes apply without a restart.
func NewFromConfig(dir string) secrets.Store {
	return &credStore{fromConfig: true, dir: dir}
}

func idToServerURL(id secrets.ID) string {
	return entryPrefix + id.String()
}

// trimRegistryLabel strips the prefix the `secretservice` helper adds to list keys.
func trimRegistryLabel(serverURL string) string {
	return strings.TrimPrefix(serverURL, "Registry credentials for ")
}

// keyToID parses a shim entry key and rejects login keys.
func keyToID(serverURL string) (secrets.ID, error) {
	key, ok := strings.CutPrefix(trimRegistryLabel(serverURL), entryPrefix)
	if !ok {
		return nil, fmt.Errorf("not a %q entry", entryPrefix)
	}
	return secrets.ParseID(key)
}

// configured returns the helper to run or an error.
func (s *credStore) configured() (string, error) {
	if !s.fromConfig {
		if s.helper == "" {
			return "", errUnconfigured
		}
		return s.helper, nil
	}
	cfg, err := config.Load(s.dir)
	if err != nil {
		return "", fmt.Errorf("loading docker config: %w", err)
	}
	if cfg == nil || cfg.CredentialsStore == "" {
		return "", errUnconfigured
	}
	return "docker-credential-" + cfg.CredentialsStore, nil
}

// The helper runs under `ctx`. Cancelling ends a blocked prompt.
func (s *credStore) program(ctx context.Context, helper string) client.ProgramFunc {
	return func(args ...string) client.Program {
		cmd := helperCommand(ctx, helper, args)
		if s.env != nil {
			cmd.Env = s.env
		}
		cmd.Stderr = os.Stderr
		return shellProgram{cmd}
	}
}

// helperCommand builds the helper's command.
func helperCommand(ctx context.Context, helper string, args []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, helper)
	cmd.Args = append(cmd.Args, args...)
	cmd.WaitDelay = time.Second // bounds the wait for a child like `gpg`
	return cmd
}

type shellProgram struct{ cmd *exec.Cmd }

func (p shellProgram) Output() ([]byte, error) { return p.cmd.Output() }

func (p shellProgram) Input(in io.Reader) { p.cmd.Stdin = in }

// getError drops the JSON reply, which can hold the secret.
func getError(err error) error {
	if msg, out, found := strings.Cut(err.Error(), ", out: `"); found && strings.HasPrefix(out, "{") {
		return errors.New(msg)
	}
	return err
}

func (s *credStore) Save(ctx context.Context, id secrets.ID, secret secrets.Secret) error {
	helper, err := s.configured()
	if err != nil {
		return err
	}

	val, err := secret.Marshal()
	if err != nil {
		return fmt.Errorf("marshal secret: %w", err)
	}
	// Helpers that trim trailing newlines would store this as empty.
	if len(bytes.Trim(val, "\r\n")) == 0 {
		return secrets.ErrEmptySecret
	}
	// JSON would turn invalid UTF-8 into U+FFFD. The keyring stops at NUL.
	if !utf8.Valid(val) || bytes.IndexByte(val, 0) >= 0 {
		return errors.New("secret value must be valid UTF-8 without NUL bytes")
	}
	if len(secret.Metadata()) > 0 {
		return errors.New("metadata is not supported by credential helpers")
	}

	creds := &credentials.Credentials{
		ServerURL: idToServerURL(id),
		Username:  helperUsername,
		Secret:    string(val),
	}
	return client.Store(s.program(ctx, helper), creds)
}

// Upsert is Save: helpers replace an existing entry in place.
func (s *credStore) Upsert(ctx context.Context, id secrets.ID, secret secrets.Secret) error {
	return s.Save(ctx, id, secret)
}

func (s *credStore) Get(ctx context.Context, id secrets.ID) (secrets.Secret, error) {
	helper, err := s.configured()
	if err != nil {
		return nil, err
	}
	cred, err := client.Get(s.program(ctx, helper), idToServerURL(id))
	if err != nil {
		if credentials.IsErrCredentialsNotFound(err) {
			return nil, secrets.ErrNotFound
		}
		return nil, fmt.Errorf("get secret: %w", getError(err))
	}

	// No metadata, since `Save` rejects it.
	return pass.NewPassValue([]byte(cred.Secret)), nil
}

func (s *credStore) Delete(ctx context.Context, id secrets.ID) error {
	helper, err := s.configured()
	if err != nil {
		return err
	}
	if err := client.Erase(s.program(ctx, helper), idToServerURL(id)); err != nil {
		// docker-credential-pass fails on a missing entry.
		if _, getErr := client.Get(s.program(ctx, helper), idToServerURL(id)); credentials.IsErrCredentialsNotFound(getErr) {
			return nil
		}
		return err
	}
	return nil
}

// list returns shim entries by ID with their helper key.
func (s *credStore) list(ctx context.Context, helper string) (map[secrets.ID]string, error) {
	helperList, err := client.List(s.program(ctx, helper))
	if err != nil {
		return nil, fmt.Errorf("list secrets: %w", err)
	}

	entries := make(map[secrets.ID]string, len(helperList))
	for serverURL := range helperList {
		id, err := keyToID(serverURL)
		if err != nil {
			// No key in the message: skipped keys are login hosts.
			logger.WithError(err).Debug("skipping credential entry")
			continue
		}
		entries[id] = serverURL
	}
	return entries, nil
}

func (s *credStore) GetAllMetadata(ctx context.Context) (map[secrets.ID]secrets.Secret, error) {
	helper, err := s.configured()
	if err != nil {
		return nil, err
	}
	entries, err := s.list(ctx, helper)
	if err != nil {
		return nil, err
	}

	result := make(map[secrets.ID]secrets.Secret, len(entries))
	for id := range entries {
		result[id] = pass.NewPassValue(nil)
	}
	return result, nil
}

func (s *credStore) Filter(ctx context.Context, pattern secrets.Pattern) (map[secrets.ID]secrets.Secret, error) {
	helper, err := s.configured()
	if err != nil {
		return nil, err
	}
	entries, err := s.list(ctx, helper)
	if err != nil {
		return nil, err
	}

	result := make(map[secrets.ID]secrets.Secret)
	for id, serverURL := range entries {
		if !pattern.Match(id) {
			continue
		}
		cred, err := client.Get(s.program(ctx, helper), trimRegistryLabel(serverURL))
		if err != nil {
			// A skipped read would hide the failure.
			return nil, fmt.Errorf("get secret %q: %w", id, getError(err))
		}
		result[id] = pass.NewPassValue([]byte(cred.Secret))
	}
	return result, nil
}
