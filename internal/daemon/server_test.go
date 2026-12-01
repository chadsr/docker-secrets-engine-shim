package daemon

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	healthv1 "github.com/docker/secrets-engine/client/api/health/v1"
	pluginsv1 "github.com/docker/secrets-engine/client/api/plugins/v1"
	resolverv1 "github.com/docker/secrets-engine/client/api/resolver/v1"
	healthv1rpc "github.com/docker/secrets-engine/plugin/api/health/v1/healthv1rpc"
	registerapi "github.com/docker/secrets-engine/plugin/api/plugins/v1"
	pluginsv1rpc "github.com/docker/secrets-engine/plugin/api/plugins/v1/pluginsv1rpc"
	resolverv1rpc "github.com/docker/secrets-engine/plugin/api/resolver/v1/resolverv1rpc"
	"github.com/docker/secrets-engine/plugin/ipc"
)

func TestServer_healthcheck(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "test.sock")
	srv := NewServer(socketPath, "test-engine", "v0.1.0", "abc123", "2026-06-03")
	go srv.ListenAndServe()
	t.Cleanup(func() { srv.Close() })
	waitForSocket(t, socketPath)

	client := unixHTTPClient(socketPath)
	resp, err := client.Get("http://unix/health")
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestServer_version(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "test.sock")
	srv := NewServer(socketPath, "test-engine", "v0.1.0", "abc123", "2026-06-03")
	go srv.ListenAndServe()
	t.Cleanup(func() { srv.Close() })
	waitForSocket(t, socketPath)

	client := unixHTTPClient(socketPath)
	versionClient := healthv1rpc.NewVersionServiceClient(client, "http://unix")
	resp, err := versionClient.GetVersion(t.Context(), (&healthv1.GetVersionRequest{}))
	require.NoError(t, err)
	assert.Equal(t, "v0.1.0", resp.GetVersion())
}

func TestServer_authorize(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "test.sock")
	srv := NewServer(socketPath, "test-engine", "v0.1.0", "abc123", "2026-06-03")
	go srv.ListenAndServe()
	t.Cleanup(func() { srv.Close() })
	waitForSocket(t, socketPath)

	client := unixHTTPClient(socketPath)
	authorizerClient := resolverv1rpc.NewAuthorizerServiceClient(client, "http://unix")

	req := &resolverv1.AuthorizeRequest{}
	req.SetPatterns([]string{"db/pass", "db/*"})
	resp, err := authorizerClient.Authorize(t.Context(), req)
	require.NoError(t, err)
	assert.Equal(t, resolverv1.Decision_DECISION_ALLOW, resp.GetDecision())
	assert.False(t, resp.HasExpiresAt(), "never-expiring decision must omit the timestamp")
}

func TestServer_plugin_hijack_and_register(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "test.sock")
	srv := NewServer(socketPath, "test-engine", "v0.1.0", "abc123", "2026-06-03")
	go srv.ListenAndServe()
	t.Cleanup(func() { srv.Close() })
	waitForSocket(t, socketPath)

	conn, err := net.Dial("unix", socketPath)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	hijackedConn, err := ipc.Hijackify(conn, 2*time.Second)
	require.NoError(t, err)

	pluginMux := http.NewServeMux()
	pluginMux.Handle(resolverv1rpc.NewResolverServiceHandler(&mockPluginResolver{}))
	pluginIPC, pluginClient, err := ipc.NewClientIPC(
		testLogger{t},
		hijackedConn,
		pluginMux,
		nil,
	)
	require.NoError(t, err)
	t.Cleanup(func() { pluginIPC.Close() })

	regClient := pluginsv1rpc.NewRegisterServiceClient(pluginClient, "http://unix")
	regReq := &registerapi.RegisterPluginRequest{}
	regReq.SetName("docker-pass")
	regReq.SetVersion("v0.1.0")
	sp := &pluginsv1.SecretsProvider{}
	sp.SetPattern("**")
	regReq.SetSecretsProvider(sp)
	regResp, err := regClient.RegisterPlugin(t.Context(), regReq)
	require.NoError(t, err)
	assert.Equal(t, "test-engine", regResp.GetEngineName())

	plugins := srv.Registry.List()
	require.Len(t, plugins, 1)
	assert.Equal(t, "docker-pass", plugins[0].Name)
	assert.NotNil(t, plugins[0].Client)
}

func TestServer_resolve_secret_through_plugin(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "test.sock")
	srv := NewServer(socketPath, "test-engine", "v0.1.0", "abc123", "2026-06-03")
	go srv.ListenAndServe()
	t.Cleanup(func() { srv.Close() })
	waitForSocket(t, socketPath)

	conn, err := net.Dial("unix", socketPath)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })

	hijackedConn, err := ipc.Hijackify(conn, 2*time.Second)
	require.NoError(t, err)

	pluginMux := http.NewServeMux()
	pluginMux.Handle(resolverv1rpc.NewResolverServiceHandler(&mockPluginResolver{}))
	pluginIPC, pluginClient, err := ipc.NewClientIPC(
		testLogger{t},
		hijackedConn,
		pluginMux,
		nil,
	)
	require.NoError(t, err)
	t.Cleanup(func() { pluginIPC.Close() })

	regClient := pluginsv1rpc.NewRegisterServiceClient(pluginClient, "http://unix")
	regReq := &registerapi.RegisterPluginRequest{}
	regReq.SetName("docker-pass")
	regReq.SetVersion("v0.1.0")
	sp := &pluginsv1.SecretsProvider{}
	sp.SetPattern("**")
	regReq.SetSecretsProvider(sp)
	_, err = regClient.RegisterPlugin(t.Context(), regReq)
	require.NoError(t, err)

	daemonClient := unixHTTPClient(socketPath)
	resolverClient := resolverv1rpc.NewResolverServiceClient(daemonClient, "http://unix")

	req := &resolverv1.GetSecretsRequest{}
	req.SetPattern("mysecret")
	resp, err := resolverClient.GetSecrets(t.Context(), req)
	require.NoError(t, err)
	require.Len(t, resp.GetEnvelopes(), 1)
	assert.Equal(t, "mysecret", resp.GetEnvelopes()[0].GetId())
	assert.Equal(t, []byte("resolved-value"), resp.GetEnvelopes()[0].GetValue())
}

func TestServer_abstract_socket_no_filesystem_path(t *testing.T) {
	t.Chdir(t.TempDir())

	socketPath := fmt.Sprintf("@docker-secrets-engine-test-%d/daemon.sock", os.Getpid())
	srv := NewServer(socketPath, "test-engine", "v0.1.0", "abc123", "2026-06-03")
	go srv.ListenAndServe()
	t.Cleanup(func() { srv.Close() })

	require.Eventually(t, func() bool {
		conn, err := net.Dial("unix", socketPath)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	}, 5*time.Second, 10*time.Millisecond)

	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	assert.Empty(t, entries, "abstract socket must not create files or directories")
}

type mockPluginResolver struct{}

func (m *mockPluginResolver) GetSecrets(
	_ context.Context, req *resolverv1.GetSecretsRequest,
) (*resolverv1.GetSecretsResponse, error) {
	envelope := &resolverv1.GetSecretsResponse_Envelope{}
	envelope.SetId(req.GetPattern())
	envelope.SetValue([]byte("resolved-value"))
	resp := &resolverv1.GetSecretsResponse{}
	resp.SetEnvelopes([]*resolverv1.GetSecretsResponse_Envelope{envelope})
	return resp, nil
}

func unixHTTPClient(socketPath string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", socketPath)
			},
		},
	}
}

func waitForSocket(t *testing.T, socketPath string) {
	t.Helper()
	require.Eventually(t, func() bool {
		_, err := os.Stat(socketPath)
		return err == nil
	}, 5*time.Second, 10*time.Millisecond)
}

// testLogger satisfies ipc.Logger.
type testLogger struct{ t *testing.T }

func (l testLogger) Printf(format string, args ...any) { l.t.Logf(format, args...) }

func (l testLogger) Errorf(format string, args ...any) { l.t.Errorf(format, args...) }
