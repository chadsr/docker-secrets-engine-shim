package main

import (
	"context"
	"errors"
	"testing"

	"github.com/chadsr/docker-secrets-engine-shim/internal/daemon"
	"github.com/containerd/nri/pkg/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	seclient "github.com/docker/secrets-engine/client"
	seapi "github.com/docker/secrets-engine/client/config"
	"github.com/docker/secrets-engine/secrets"
)

type fakeClient struct {
	seclient.Client
	getSecrets func(ctx context.Context, pattern secrets.Pattern) ([]secrets.Envelope, error)
}

func (f *fakeClient) GetSecrets(ctx context.Context, pattern secrets.Pattern) ([]secrets.Envelope, error) {
	return f.getSecrets(ctx, pattern)
}

func staticClient(envelopes []secrets.Envelope, err error) *fakeClient {
	return &fakeClient{getSecrets: func(context.Context, secrets.Pattern) ([]secrets.Envelope, error) {
		return envelopes, err
	}}
}

func resolvingClient(values map[string]string) *fakeClient {
	return &fakeClient{getSecrets: func(_ context.Context, pattern secrets.Pattern) ([]secrets.Envelope, error) {
		v, ok := values[pattern.String()]
		if !ok {
			return nil, errors.New("not found")
		}
		return []secrets.Envelope{{Value: []byte(v)}}, nil
	}}
}

func TestStandaloneSocketPath(t *testing.T) {
	assert.Equal(t, "@docker-secrets-engine/1000/daemon.sock", standaloneSocketPath(1000))
}

// The plugin computes the socket path itself; it must stay equal to the SDK's, which the daemon binds.
func TestStandaloneSocketPathMatchesSDK(t *testing.T) {
	assert.Equal(t, seapi.StandaloneSocketPath(), standaloneSocketPath(daemon.OwnUID()))
}

// Configure never fails: an unusable config leaves the plugin registered but unconfigured.
func TestConfigure(t *testing.T) {
	t.Run("uid from the config", func(t *testing.T) {
		p := &nriPlugin{}
		// Configure never dials, so any uid works.
		_, err := p.Configure(t.Context(), "uid: 1000", "docker", "1.0")
		require.NoError(t, err)
		assert.NotNil(t, p.client)
	})

	t.Run("no uid is the plugin's own", func(t *testing.T) {
		p := &nriPlugin{}
		_, err := p.Configure(t.Context(), "{}", "docker", "1.0")
		require.NoError(t, err)
		assert.NotNil(t, p.client)
	})

	t.Run("unusable config stays registered", func(t *testing.T) {
		p := &nriPlugin{}
		_, err := p.Configure(t.Context(), "uid: \"1000\"", "docker", "1.0")
		require.NoError(t, err)
		assert.Nil(t, p.client)
	})
}

func TestDialDaemon(t *testing.T) {
	_, socketPath := testDaemon(t)

	uid := daemon.OwnUID()
	client, err := seclient.New(seclient.WithDialContext(dialDaemon(uid, socketPath)))
	require.NoError(t, err)
	v, err := client.Version(t.Context())
	require.NoError(t, err)
	assert.Equal(t, commit, v.CommitHash)

	// A daemon served by another user is refused before any request is sent.
	client, err = seclient.New(seclient.WithDialContext(dialDaemon(uid+1, socketPath)))
	require.NoError(t, err)
	_, err = client.Version(t.Context())
	assert.ErrorIs(t, err, daemon.ErrUntrustedPeer)
}

// The drop-in file is YAML: its parser decides what a uid is.
func TestConfigUID(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    uint32
		wantErr bool
	}{
		{"uid", "uid: 1000\n", 1000, false},
		{"comment", "uid: 1000 # the user\n", 1000, false},
		{"hex", "uid: 0x3e8\n", 1000, false},
		{"value on the next line", "uid:\n  1000\n", 1000, false},
		{"other keys", "# comment\nuid: 4242\nother: x\n", 0, true},
		{"zero is root", "uid: 0\n", 0, false},
		{"no uid is the plugin's own", "{}\n", daemon.OwnUID(), false},
		{"no value is the plugin's own", "uid:\n", daemon.OwnUID(), false},
		{"empty is the plugin's own", "", daemon.OwnUID(), false},
		{"blank is the plugin's own", " \n", daemon.OwnUID(), false},
		{"comment only", "# nothing\n", daemon.OwnUID(), false},
		{"no space after the colon", "uid:1000", 0, true},
		{"quoted", "uid: \"1000\"\n", 0, true},
		{"integral float", "uid: 1000.0\n", 1000, false},
		{"infinite", "uid: .inf\n", 0, true},
		{"duplicate keys", "uid: 1\nuid: 2\n", 0, true},
		{"not a number", "uid: abc\n", 0, true},
		{"negative", "uid: -1\n", 0, true},
		{"too large", "uid: 4294967296\n", 0, true},
		{"not a mapping", "- uid: 1000\n", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			uid, err := configUID(tt.in)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, uid)
		})
	}
}

func TestResolve(t *testing.T) {
	t.Run("exact match", func(t *testing.T) {
		p := &nriPlugin{client: staticClient([]secrets.Envelope{{Value: []byte("s3cr3t")}}, nil)}
		v, err := p.resolve(t.Context(), "db/pass")
		require.NoError(t, err)
		assert.Equal(t, "s3cr3t", v)
	})

	t.Run("no match", func(t *testing.T) {
		p := &nriPlugin{client: staticClient(nil, nil)}
		_, err := p.resolve(t.Context(), "db/pass")
		assert.ErrorIs(t, err, secrets.ErrNotFound)
	})

	t.Run("several matches take the first", func(t *testing.T) {
		p := &nriPlugin{client: staticClient([]secrets.Envelope{{Value: []byte("a")}, {Value: []byte("b")}}, nil)}
		v, err := p.resolve(t.Context(), "db/*")
		require.NoError(t, err)
		assert.Equal(t, "a", v)
	})

	t.Run("client error", func(t *testing.T) {
		p := &nriPlugin{client: staticClient(nil, errors.New("daemon unreachable"))}
		_, err := p.resolve(t.Context(), "db/pass")
		assert.ErrorContains(t, err, "daemon unreachable")
	})

	t.Run("invalid pattern", func(t *testing.T) {
		p := &nriPlugin{client: staticClient(nil, nil)}
		_, err := p.resolve(t.Context(), "a=b")
		assert.ErrorContains(t, err, "invalid se://a=b")
	})
}

func TestCreateContainer(t *testing.T) {
	create := func(t *testing.T, p *nriPlugin, env []string) *api.ContainerAdjustment {
		t.Helper()
		adj, updates, err := p.CreateContainer(t.Context(), nil, &api.Container{Name: "test", Env: env})
		require.NoError(t, err)
		assert.Empty(t, updates)
		return adj
	}

	adjustments := func(t *testing.T, adj *api.ContainerAdjustment) (added map[string]string, removed map[string]bool) {
		t.Helper()
		added, removed = map[string]string{}, map[string]bool{}
		for _, kv := range adj.Env {
			if key, marked := api.IsMarkedForRemoval(kv.Key); marked {
				removed[key] = true
			} else {
				added[kv.Key] = kv.Value
			}
		}
		return added, removed
	}

	t.Run("resolves se:// env", func(t *testing.T) {
		p := &nriPlugin{client: resolvingClient(map[string]string{"db/pass": "s3cr3t"})}
		adj := create(t, p, []string{"TOKEN=se://db/pass"})
		added, removed := adjustments(t, adj)
		assert.Equal(t, map[string]string{"TOKEN": "s3cr3t"}, added)
		assert.Contains(t, removed, "TOKEN")
	})

	t.Run("resolves multiple and leaves plain env alone", func(t *testing.T) {
		p := &nriPlugin{client: resolvingClient(map[string]string{"a": "1", "b": "2"})}
		adj := create(t, p, []string{"A=se://a", "B=se://b", "C=plain"})
		added, _ := adjustments(t, adj)
		assert.Equal(t, map[string]string{"A": "1", "B": "2"}, added)
	})

	t.Run("non-prefixed se:// ignored", func(t *testing.T) {
		p := &nriPlugin{client: resolvingClient(nil)}
		adj := create(t, p, []string{"X=pre se://a"})
		assert.Empty(t, adj.Env)
	})

	t.Run("entry without equals ignored", func(t *testing.T) {
		p := &nriPlugin{client: resolvingClient(nil)}
		adj := create(t, p, []string{"INVALID"})
		assert.Empty(t, adj.Env)
	})

	t.Run("value with extra equals not a secret", func(t *testing.T) {
		p := &nriPlugin{client: resolvingClient(nil)}
		adj := create(t, p, []string{"K=a=b"})
		assert.Empty(t, adj.Env)
	})

	t.Run("unconfigured plugin fails closed", func(t *testing.T) {
		p := &nriPlugin{}
		_, _, err := p.CreateContainer(t.Context(), nil, &api.Container{Name: "test", Env: []string{"TOKEN=se://db/pass"}})
		assert.ErrorIs(t, err, errNotConfigured)
	})

	t.Run("unconfigured plugin leaves plain env alone", func(t *testing.T) {
		p := &nriPlugin{}
		adj := create(t, p, []string{"C=plain", "X=pre se://a"})
		assert.Empty(t, adj.Env)
	})

	// dockerd and `docker pass run` accept any non-empty name.
	t.Run("any variable name resolves", func(t *testing.T) {
		p := &nriPlugin{client: resolvingClient(map[string]string{"a": "1"})}
		for _, key := range []string{"FOO-BAR", "A(1)", "A B", "A.B"} {
			added, removed := adjustments(t, create(t, p, []string{key + "=se://a"}))
			assert.Equal(t, map[string]string{key: "1"}, added, key)
			assert.Equal(t, map[string]bool{key: true}, removed, key)
		}
	})

	// NRI takes a leading dash as removal.
	t.Run("name starting with a dash fails closed", func(t *testing.T) {
		p := &nriPlugin{client: resolvingClient(map[string]string{"a": "1"})}
		ctr := &api.Container{Name: "test", Env: []string{"FOO=plain", "-FOO=se://a"}}
		_, _, err := p.CreateContainer(t.Context(), nil, ctr)
		assert.ErrorIs(t, err, errEnvName)
		// A plain value under that name is left alone.
		assert.Empty(t, create(t, p, []string{"-FOO=plain"}).Env)
	})

	t.Run("resolution error fails container creation", func(t *testing.T) {
		p := &nriPlugin{client: staticClient(nil, nil)}
		_, _, err := p.CreateContainer(t.Context(), nil, &api.Container{Name: "test", Env: []string{"TOKEN=se://missing"}})
		assert.ErrorIs(t, err, secrets.ErrNotFound)
	})
}
