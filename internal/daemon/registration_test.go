package daemon

import (
	"context"
	"net/http"
	"testing"

	rpc "github.com/docker/secrets-engine/plugin/rpc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pluginsv1 "github.com/docker/secrets-engine/client/api/plugins/v1"
	registerapi "github.com/docker/secrets-engine/plugin/api/plugins/v1"
	"github.com/docker/secrets-engine/secrets"
)

func ctxWithPluginClient(ctx context.Context, c *http.Client) context.Context {
	ref := &PluginClientRef{}
	ref.Set(c)
	return context.WithValue(ctx, pluginClientKey{}, ref)
}

func TestRegistrationService_RegisterPlugin_binds_client_from_request_context(t *testing.T) {
	registry := NewRegistry()
	svc := &RegistrationService{Registry: registry}

	client := &http.Client{}
	_, err := svc.RegisterPlugin(ctxWithPluginClient(t.Context(), client), registerReq("test-plugin", "v1.0.0", "**"))
	require.NoError(t, err)

	plugins := registry.List()
	require.Len(t, plugins, 1)
	assert.Equal(t, client, plugins[0].Client, "registration must bind to the client of the connection it arrived on")
	assert.Equal(t, "v1.0.0", plugins[0].Version)
}

func TestRegistrationService_RegisterPlugin(t *testing.T) {
	registry := NewRegistry()
	svc := &RegistrationService{Registry: registry, EngineName: "test-engine", Version: "test-v0.1.0"}

	req := registerReq("test-plugin", "v1.0.0", "**")

	resp, err := svc.RegisterPlugin(ctxWithPluginClient(t.Context(), &http.Client{}), req)
	require.NoError(t, err)
	assert.Equal(t, "test-engine", resp.GetEngineName())
	assert.Equal(t, "test-v0.1.0", resp.GetEngineVersion())

	plugins := registry.List()
	require.Len(t, plugins, 1)
	assert.Equal(t, "test-plugin", plugins[0].Name)
	assert.Equal(t, secrets.MustParsePattern("**"), plugins[0].Pattern)
}

func TestRegistrationService_RegisterPlugin_invalid_pattern(t *testing.T) {
	registry := NewRegistry()
	svc := &RegistrationService{Registry: registry}

	req := registerReq("bad-plugin", "v1.0.0", "!!!invalid!!!")

	_, err := svc.RegisterPlugin(ctxWithPluginClient(t.Context(), &http.Client{}), req)
	assert.Error(t, err)
}

func TestRegistrationService_RegisterPlugin_invalid_name(t *testing.T) {
	registry := NewRegistry()
	svc := &RegistrationService{Registry: registry}

	_, err := svc.RegisterPlugin(ctxWithPluginClient(t.Context(), &http.Client{}), registerReq("", "v1.0.0", "**"))
	require.Error(t, err)
	assert.Equal(t, rpc.CodeInvalidArgument, rpc.CodeOf(err))
	assert.Empty(t, registry.List())
}

func TestRegistrationService_RegisterPlugin_invalid_version(t *testing.T) {
	registry := NewRegistry()
	svc := &RegistrationService{Registry: registry}

	for _, version := range []string{"", "1.0.0", "vlatest"} {
		_, err := svc.RegisterPlugin(
			ctxWithPluginClient(t.Context(), &http.Client{}), registerReq("test-plugin", version, "**"))
		require.Error(t, err, "version %q must be rejected", version)
		assert.Equal(t, rpc.CodeInvalidArgument, rpc.CodeOf(err))
	}
	assert.Empty(t, registry.List())
}

func TestRegistrationService_RegisterPlugin_requires_plugin_connection(t *testing.T) {
	registry := NewRegistry()
	svc := &RegistrationService{Registry: registry}

	_, err := svc.RegisterPlugin(t.Context(), registerReq("test-plugin", "v1.0.0", "**"))
	require.Error(t, err)
	assert.Equal(t, rpc.CodeFailedPrecondition, rpc.CodeOf(err))
	assert.Empty(t, registry.List())
}

func TestRegistrationService_RegisterPlugin_duplicate(t *testing.T) {
	registry := NewRegistry()
	svc := &RegistrationService{Registry: registry}

	ctx := ctxWithPluginClient(t.Context(), &http.Client{})
	req := registerReq("dup", "v1.0.0", "**")

	_, err := svc.RegisterPlugin(ctx, req)
	require.NoError(t, err)

	_, err = svc.RegisterPlugin(ctx, req)
	assert.NoError(t, err)

	plugins := registry.List()
	assert.Len(t, plugins, 1)
}

func registerReq(name, ver, pattern string) *registerapi.RegisterPluginRequest {
	sp := &pluginsv1.SecretsProvider{}
	sp.SetPattern(pattern)
	req := &registerapi.RegisterPluginRequest{}
	req.SetName(name)
	req.SetVersion(ver)
	req.SetSecretsProvider(sp)
	return req
}
