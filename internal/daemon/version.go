package daemon

import (
	"context"

	healthv1 "github.com/docker/secrets-engine/client/api/health/v1"
)

// VersionService reports the daemon's version, commit hash, and build date.
type VersionService struct {
	Version    string
	CommitHash string
	Date       string
}

// GetVersion returns the build information.
func (s *VersionService) GetVersion(
	_ context.Context, _ *healthv1.GetVersionRequest,
) (*healthv1.GetVersionResponse, error) {
	resp := &healthv1.GetVersionResponse{}
	resp.SetVersion(s.Version)
	resp.SetCommitHash(s.CommitHash)
	resp.SetDate(s.Date)
	return resp, nil
}
