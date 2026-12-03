package daemon

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pluginsv1 "github.com/docker/secrets-engine/client/api/plugins/v1"
	"github.com/docker/secrets-engine/secrets"
)

func TestManagementService_ListPlugins(t *testing.T) {
	registry := NewRegistry()
	pattern := secrets.MustParsePattern("**")
	registry.Register("test-plugin", "v1.0.0", pattern, &mockPluginResolver{})

	svc := &ManagementService{Registry: registry}
	resp, err := svc.ListPlugins(t.Context(), (&pluginsv1.ListPluginsRequest{}))
	require.NoError(t, err)
	require.Len(t, resp.GetPlugins(), 1)
	assert.Equal(t, "test-plugin", resp.GetPlugins()[0].GetName())
	assert.Equal(t, "v1.0.0", resp.GetPlugins()[0].GetVersion())
	assert.Equal(t, pluginsv1.RunStatus_RUN_STATUS_RUNNING, resp.GetPlugins()[0].GetRunStatus())
	// The plugin is built in, not launched.
	assert.False(t, resp.GetPlugins()[0].GetExternal())
}

func TestManagementService_ListPlugins_empty(t *testing.T) {
	registry := NewRegistry()
	svc := &ManagementService{Registry: registry}

	resp, err := svc.ListPlugins(t.Context(), (&pluginsv1.ListPluginsRequest{}))
	require.NoError(t, err)
	assert.Empty(t, resp.GetPlugins())
}

// Both RPCs answer the same; the code is part of the error text.
func TestManagementService_PluginConfigChanges(t *testing.T) {
	registry := NewRegistry()
	registry.Register("docker-pass", "v1.0.0", secrets.MustParsePattern("**"), &mockPluginResolver{})
	svc := &ManagementService{Registry: registry}

	for name, tc := range map[string]struct {
		plugin string
		want   string
	}{
		"registered": {"docker-pass", "failed_precondition: plugin not configurable"},
		"unknown":    {"nope", "not_found: plugin not found"},
	} {
		t.Run(name, func(t *testing.T) {
			enable, disable := &pluginsv1.EnablePluginRequest{}, &pluginsv1.DisablePluginRequest{}
			enable.SetName(tc.plugin)
			disable.SetName(tc.plugin)
			_, err := svc.EnablePlugin(t.Context(), enable)
			assert.EqualError(t, err, tc.want)
			_, err = svc.DisablePlugin(t.Context(), disable)
			assert.EqualError(t, err, tc.want)
		})
	}
}
