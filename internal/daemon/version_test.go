package daemon

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	healthv1 "github.com/docker/secrets-engine/client/api/health/v1"
)

func TestVersionService_GetVersion(t *testing.T) {
	svc := &VersionService{
		Version:    "v0.1.0",
		CommitHash: "abc123",
		Date:       "2026-06-03",
	}

	resp, err := svc.GetVersion(t.Context(), (&healthv1.GetVersionRequest{}))
	require.NoError(t, err)
	assert.Equal(t, "v0.1.0", resp.GetVersion())
	assert.Equal(t, "abc123", resp.GetCommitHash())
	assert.Equal(t, "2026-06-03", resp.GetDate())
}
