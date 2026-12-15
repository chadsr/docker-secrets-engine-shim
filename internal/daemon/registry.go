package daemon

import (
	"sync"

	resolverv1rpc "github.com/docker/secrets-engine/plugin/api/resolver/v1/resolverv1rpc"
	"github.com/docker/secrets-engine/secrets"
)

// PluginEntry is a registered plugin.
type PluginEntry struct {
	Name    string
	Version string
	Pattern secrets.Pattern
	Handler resolverv1rpc.ResolverServiceHandler
}

// Registry holds the registered plugins and is safe for concurrent use.
type Registry struct {
	mu      sync.RWMutex
	plugins map[string]PluginEntry
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry {
	return &Registry{
		plugins: make(map[string]PluginEntry),
	}
}

// Register stores the plugin, replacing any previous entry of that name.
func (r *Registry) Register(
	name, version string, pattern secrets.Pattern, handler resolverv1rpc.ResolverServiceHandler,
) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.plugins[name] = PluginEntry{
		Name:    name,
		Version: version,
		Pattern: pattern,
		Handler: handler,
	}
}

// FindForPattern returns a plugin whose pattern overlaps pattern.
func (r *Registry) FindForPattern(pattern secrets.Pattern) (PluginEntry, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, p := range r.plugins {
		if p.Pattern.Overlaps(pattern) {
			return p, true
		}
	}
	return PluginEntry{}, false
}

// List returns the registered plugins in an unspecified order.
func (r *Registry) List() []PluginEntry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make([]PluginEntry, 0, len(r.plugins))
	for _, p := range r.plugins {
		result = append(result, p)
	}
	return result
}
