package credstore

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/docker/cli/cli/config"
	"github.com/docker/cli/cli/config/configfile"
	"github.com/docker/docker-credential-helpers/client"
	"github.com/docker/docker-credential-helpers/credentials"
	"github.com/sirupsen/logrus"

	pass "github.com/docker/secrets-engine/plugins/pass/store"
	"github.com/docker/secrets-engine/secrets"
)

var logger = logrus.WithField("component", "credstore")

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
	return id.String()
}

// trimRegistryLabel strips the "Registry credentials for " prefix that secretservice adds to list keys.
func trimRegistryLabel(serverURL string) string {
	return strings.TrimPrefix(serverURL, "Registry credentials for ")
}

// keyToID converts a credential-helper key to a secret ID.
func keyToID(serverURL string) (secrets.ID, error) {
	return secrets.ParseID(trimRegistryLabel(serverURL))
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

	creds := &credentials.Credentials{
		ServerURL: idToServerURL(id),
		Username:  id.String(),
		Secret:    string(val),
	}
	return client.Store(s.programFunc, creds)
}

func (s *credStore) Upsert(ctx context.Context, id secrets.ID, secret secrets.Secret) error {
	if err := s.configured(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	_ = client.Erase(s.programFunc, idToServerURL(id))

	val, err := secret.Marshal()
	if err != nil {
		return fmt.Errorf("marshal secret: %w", err)
	}

	creds := &credentials.Credentials{
		ServerURL: idToServerURL(id),
		Username:  id.String(),
		Secret:    string(val),
	}
	return client.Store(s.programFunc, creds)
}

func (s *credStore) Get(_ context.Context, id secrets.ID) (secrets.Secret, error) {
	if err := s.configured(); err != nil {
		return nil, err
	}
	cred, err := client.Get(s.programFunc, idToServerURL(id))
	if err != nil {
		return nil, fmt.Errorf("get secret: %w", err)
	}

	pv := pass.NewPassValue([]byte(cred.Secret))
	if md := secretMetadata(cred); md != nil {
		_ = pv.SetMetadata(md)
	}
	return pv, nil
}

func (s *credStore) Delete(_ context.Context, id secrets.ID) error {
	if err := s.configured(); err != nil {
		return err
	}
	return client.Erase(s.programFunc, idToServerURL(id))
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
	for serverURL, username := range list {
		id, err := keyToID(serverURL)
		if err != nil {
			logger.WithError(err).WithField("key", serverURL).Debug("skipping credential entry: unparseable key")
			continue
		}
		pv := pass.NewPassValue(nil)
		_ = pv.SetMetadata(map[string]string{"ServerURL": serverURL, "Username": username})
		result[id] = pv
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
			logger.WithError(err).WithField("key", serverURL).Debug("skipping credential entry: unparseable key")
			continue
		}
		if !pattern.Match(id) {
			continue
		}
		cred, err := client.Get(s.programFunc, trimRegistryLabel(serverURL))
		if err != nil {
			logger.WithError(err).WithField("key", serverURL).Debug("skipping credential entry: get failed")
			continue
		}
		pv := pass.NewPassValue([]byte(cred.Secret))
		if md := secretMetadata(cred); md != nil {
			_ = pv.SetMetadata(md)
		}
		result[id] = pv
	}
	return result, nil
}

func secretMetadata(cred *credentials.Credentials) map[string]string {
	md := map[string]string{
		"ServerURL": cred.ServerURL,
		"Username":  cred.Username,
	}
	return md
}
