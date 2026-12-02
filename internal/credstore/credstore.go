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
	// entryPrefix keeps shim entries apart from the `docker login` credentials in the same store.
	// A scheme, because docker login stores its server as typed: "docker-pass:5000" could be a login.
	entryPrefix = "docker-pass://"
	// helperUsername is constant and must never contain a secret ID: helpers use it as a path segment.
	helperUsername = "docker-pass-cli"
)

type credStore struct {
	// helper is the credential helper binary; empty leaves the store unconfigured.
	helper string
	// fromConfig and dir name the helper after the Docker config in dir before each use: a daemon keeps one store
	// for its lifetime, and a helper set or changed meanwhile must apply without a restart.
	fromConfig bool
	dir        string
	// env replaces the process environment for the helper; nil inherits it.
	env []string
}

var _ secrets.Store = &credStore{}

var errUnconfigured = errors.New("no credential helper configured: set credsStore in the Docker config")

// New returns a store served by the named helper; an empty name leaves it unconfigured.
func New(helper string) secrets.Store {
	return &credStore{helper: helper}
}

// NewFromConfig returns a store served by the Docker config's credsStore helper in dir, or an unconfigured one.
// The config is read before each use, so a helper change applies without a restart; an empty dir is Docker's default.
func NewFromConfig(dir string) secrets.Store {
	return &credStore{fromConfig: true, dir: dir}
}

func idToServerURL(id secrets.ID) string {
	return entryPrefix + id.String()
}

// trimRegistryLabel strips the "Registry credentials for " prefix that secretservice adds to list keys.
func trimRegistryLabel(serverURL string) string {
	return strings.TrimPrefix(serverURL, "Registry credentials for ")
}

// keyToID parses a shim entry key; `docker login` keys in the same store are not secrets.
func keyToID(serverURL string) (secrets.ID, error) {
	key, ok := strings.CutPrefix(trimRegistryLabel(serverURL), entryPrefix)
	if !ok {
		return nil, fmt.Errorf("not a %q entry", entryPrefix)
	}
	return secrets.ParseID(key)
}

// configured returns the helper to run, or why the store cannot be used.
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

// program runs the helper under the caller's context: a cancelled request ends a helper that is blocked on a prompt.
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

// helperCommand builds the helper's command. Binary as a parameter, args via cmd.Args: the form gosec G204 accepts.
// WaitDelay stops the wait for a child, such as gpg, that outlives the helper.
func helperCommand(ctx context.Context, helper string, args []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, helper)
	cmd.Args = append(cmd.Args, args...)
	cmd.WaitDelay = time.Second
	return cmd
}

type shellProgram struct{ cmd *exec.Cmd }

func (p shellProgram) Output() ([]byte, error) { return p.cmd.Output() }

func (p shellProgram) Input(in io.Reader) { p.cmd.Stdin = in }

// getError drops a JSON reply, which can hold the secret, and keeps the helper's reason for failing.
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
	// The helper protocol is JSON, which would silently turn invalid UTF-8 into U+FFFD; keyrings stop at NUL.
	if !utf8.Valid(val) || bytes.IndexByte(val, 0) >= 0 {
		return errors.New("secret value must be valid UTF-8 without NUL: credential helpers cannot store raw bytes")
	}
	if len(secret.Metadata()) > 0 {
		return errors.New("metadata is not supported: credential helpers cannot store it")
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

	// No metadata: Save rejects it, so a value read here passes Save again.
	return pass.NewPassValue([]byte(cred.Secret)), nil
}

func (s *credStore) Delete(ctx context.Context, id secrets.ID) error {
	helper, err := s.configured()
	if err != nil {
		return err
	}
	if err := client.Erase(s.program(ctx, helper), idToServerURL(id)); err != nil {
		// docker-credential-pass fails on a missing entry; a missing secret is a no-op.
		if _, getErr := client.Get(s.program(ctx, helper), idToServerURL(id)); credentials.IsErrCredentialsNotFound(getErr) {
			return nil
		}
		return err
	}
	return nil
}

// list returns the shim entries by ID with their helper key.
func (s *credStore) list(ctx context.Context, helper string) (map[secrets.ID]string, error) {
	helperList, err := client.List(s.program(ctx, helper))
	if err != nil {
		return nil, fmt.Errorf("list secrets: %w", err)
	}

	entries := make(map[secrets.ID]string, len(helperList))
	for serverURL := range helperList {
		id, err := keyToID(serverURL)
		if err != nil {
			// No key in the message: skipped keys are the user's docker login hosts.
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
			// A skipped read would surface as "secret not found" and hide the real failure.
			return nil, fmt.Errorf("get secret %q: %w", id, getError(err))
		}
		result[id] = pass.NewPassValue([]byte(cred.Secret))
	}
	return result, nil
}
