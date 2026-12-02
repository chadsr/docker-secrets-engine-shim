package daemon

import (
	"context"
	"errors"

	pluginsv1 "github.com/docker/secrets-engine/client/api/plugins/v1"
	rpc "github.com/docker/secrets-engine/plugin/rpc"
)

// ManagementService answers the plugin management RPCs.
type ManagementService struct {
	Registry *Registry
}

// ListPlugins reports every registered plugin as running and built in.
func (m *ManagementService) ListPlugins(
	_ context.Context, _ *pluginsv1.ListPluginsRequest,
) (*pluginsv1.ListPluginsResponse, error) {
	entries := m.Registry.List()
	plugins := make([]*pluginsv1.Plugin, 0, len(entries))
	for _, e := range entries {
		p := &pluginsv1.Plugin{}
		p.SetName(e.Name)
		p.SetVersion(e.Version)
		p.SetExternal(false)
		p.SetRunStatus(pluginsv1.RunStatus_RUN_STATUS_RUNNING)
		sp := &pluginsv1.SecretsProvider{}
		sp.SetPattern(e.Pattern.String())
		p.SetSecretsProvider(sp)
		plugins = append(plugins, p)
	}
	resp := &pluginsv1.ListPluginsResponse{}
	resp.SetPlugins(plugins)
	return resp, nil
}

// EnablePlugin always fails: no shim plugin is configurable.
func (m *ManagementService) EnablePlugin(
	_ context.Context, req *pluginsv1.EnablePluginRequest,
) (*pluginsv1.EnablePluginResponse, error) {
	return nil, m.pluginConfigError(req.GetName())
}

// DisablePlugin always fails: no shim plugin is configurable.
func (m *ManagementService) DisablePlugin(
	_ context.Context, req *pluginsv1.DisablePluginRequest,
) (*pluginsv1.DisablePluginResponse, error) {
	return nil, m.pluginConfigError(req.GetName())
}

// pluginConfigError fails for every plugin; an unknown name is not found.
func (m *ManagementService) pluginConfigError(name string) error {
	for _, e := range m.Registry.List() {
		if e.Name == name {
			return rpc.NewError(rpc.CodeFailedPrecondition, errors.New("plugin not configurable"))
		}
	}
	return rpc.NewError(rpc.CodeNotFound, errors.New("plugin not found"))
}
