package daemon

import (
	"testing"

	"github.com/docker/secrets-engine/secrets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegistry_Register(t *testing.T) {
	r := NewRegistry()
	pattern := secrets.MustParsePattern("**")

	r.Register("test-plugin", "v1.0.0", pattern, &mockPluginResolver{})

	plugins := r.List()
	require.Len(t, plugins, 1)
	assert.Equal(t, "test-plugin", plugins[0].Name)
	assert.Equal(t, "v1.0.0", plugins[0].Version)
}

func TestRegistry_Register_duplicate_replaces_handler(t *testing.T) {
	r := NewRegistry()
	pattern := secrets.MustParsePattern("**")

	r.Register("test-plugin", "v1.0.0", pattern, &mockPluginResolver{})

	newHandler := &mockPluginResolver{}
	r.Register("test-plugin", "v1.1.0", pattern, newHandler)

	plugins := r.List()
	require.Len(t, plugins, 1)
	assert.Same(t, newHandler, plugins[0].Handler)
	assert.Equal(t, "v1.1.0", plugins[0].Version)
}

func TestRegistry_FindForPattern(t *testing.T) {
	r := NewRegistry()

	r.Register("my-plugin", "v1.0.0", secrets.MustParsePattern("docker/**"), &mockPluginResolver{})

	entry, ok := r.FindForPattern(secrets.MustParsePattern("docker/auth/token"))
	assert.True(t, ok)
	assert.Equal(t, "my-plugin", entry.Name)

	_, ok = r.FindForPattern(secrets.MustParsePattern("other/thing"))
	assert.False(t, ok)
}
