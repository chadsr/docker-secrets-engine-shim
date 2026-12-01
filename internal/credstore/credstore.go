package credstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/docker/cli/cli/config"
	"github.com/docker/cli/cli/config/configfile"
	"github.com/docker/docker-credential-helpers/client"
	"github.com/docker/docker-credential-helpers/credentials"
	"github.com/sirupsen/logrus"

	pass "github.com/docker/secrets-engine/plugins/pass/store"
	"github.com/docker/secrets-engine/secrets"
)

var logger = logrus.WithField("component", "credstore")

const (
	// entryPrefix keeps shim entries apart from the `docker login` credentials in the same store.
	// It is a scheme because docker login stores its server as typed: "docker-pass:5000" could be a login.
	entryPrefix = "docker-pass://"
	// helperUsername is constant and must never contain a secret ID: helpers use it as a path segment.
	helperUsername = "docker-pass-cli"
)

type credStore struct {
	mu          sync.Mutex
	programFunc client.ProgramFunc
	// loadErr is surfaced by configured() so config load failures aren't masked as "not configured".
	loadErr error
}

var _ secrets.Store = &credStore{}

func New(programFunc client.ProgramFunc) secrets.Store {
	return &credStore{programFunc: programFunc}
}

func NewFromConfig() secrets.Store {
	cfg, err := config.Load("")
	if err != nil {
		return &credStore{loadErr: fmt.Errorf("loading docker config: %w", err)}
	}
	return New(programFuncFromConfig(cfg))
}

func programFuncFromConfig(cfg *configfile.ConfigFile) client.ProgramFunc {
	if cfg == nil || cfg.CredentialsStore == "" {
		return nil
	}
	return client.NewShellProgramFunc("docker-credential-" + cfg.CredentialsStore)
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

func (s *credStore) configured() error {
	if s.loadErr != nil {
		return s.loadErr
	}
	if s.programFunc == nil {
		return fmt.Errorf("no credential helper configured: set credsStore in ~/.docker/config.json")
	}
	return nil
}

func (s *credStore) Save(_ context.Context, id secrets.ID, secret secrets.Secret) error {
	if err := s.configured(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	val, err := secret.Marshal()
	if err != nil {
		return fmt.Errorf("marshal secret: %w", err)
	}
	if len(val) == 0 {
		return secrets.ErrEmptySecret
	}
	// The helper protocol is JSON, which would silently turn other bytes into U+FFFD; keyrings stop at NUL.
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
	return client.Store(s.programFunc, creds)
}

// Upsert is Save: helpers replace an existing entry in place.
func (s *credStore) Upsert(ctx context.Context, id secrets.ID, secret secrets.Secret) error {
	return s.Save(ctx, id, secret)
}

func (s *credStore) Get(_ context.Context, id secrets.ID) (secrets.Secret, error) {
	if err := s.configured(); err != nil {
		return nil, err
	}
	cred, err := client.Get(s.programFunc, idToServerURL(id))
	if err != nil {
		if credentials.IsErrCredentialsNotFound(err) {
			return nil, secrets.ErrNotFound
		}
		return nil, fmt.Errorf("get secret: %w", err)
	}

	// No metadata: Save rejects it, and a value read here must be storable again.
	return pass.NewPassValue([]byte(cred.Secret)), nil
}

func (s *credStore) Delete(_ context.Context, id secrets.ID) error {
	if err := s.configured(); err != nil {
		return err
	}
	if err := client.Erase(s.programFunc, idToServerURL(id)); err != nil {
		// docker-credential-pass errors on a missing entry; upstream treats that as a no-op.
		if _, getErr := client.Get(s.programFunc, idToServerURL(id)); credentials.IsErrCredentialsNotFound(getErr) {
			return nil
		}
		return err
	}
	return nil
}

func (s *credStore) GetAllMetadata(_ context.Context) (map[secrets.ID]secrets.Secret, error) {
	if err := s.configured(); err != nil {
		return nil, err
	}
	list, err := client.List(s.programFunc)
	if err != nil {
		return nil, fmt.Errorf("list secrets: %w", err)
	}

	result := make(map[secrets.ID]secrets.Secret, len(list))
	for serverURL := range list {
		id, err := keyToID(serverURL)
		if err != nil {
			// No key in the message: the ones skipped here are the user's docker login hosts.
			logger.WithError(err).Debug("skipping credential entry")
			continue
		}
		result[id] = pass.NewPassValue(nil)
	}
	return result, nil
}

func (s *credStore) Filter(_ context.Context, pattern secrets.Pattern) (map[secrets.ID]secrets.Secret, error) {
	if err := s.configured(); err != nil {
		return nil, err
	}
	list, err := client.List(s.programFunc)
	if err != nil {
		return nil, fmt.Errorf("list secrets: %w", err)
	}

	result := make(map[secrets.ID]secrets.Secret)
	for serverURL := range list {
		id, err := keyToID(serverURL)
		if err != nil {
			logger.WithError(err).Debug("skipping credential entry")
			continue
		}
		if !pattern.Match(id) {
			continue
		}
		cred, err := client.Get(s.programFunc, trimRegistryLabel(serverURL))
		if err != nil {
			logger.WithError(err).WithField("key", serverURL).Warn("skipping credential entry: get failed")
			continue
		}
		result[id] = pass.NewPassValue([]byte(cred.Secret))
	}
	return result, nil
}
