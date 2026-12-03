package daemon

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	clientresolver "github.com/docker/secrets-engine/client/api/resolver"
	rpc "github.com/docker/secrets-engine/plugin/rpc"
	"github.com/sirupsen/logrus"

	resolverv1 "github.com/docker/secrets-engine/client/api/resolver/v1"
	"github.com/docker/secrets-engine/secrets"
)

// DaemonResolver resolves requests through the registered plugins.
type DaemonResolver struct {
	Registry *Registry
	Logger   *logrus.Entry
}

// GetSecrets resolves the pattern and returns the envelopes sorted by ID.
func (d *DaemonResolver) GetSecrets(
	ctx context.Context, req *resolverv1.GetSecretsRequest,
) (*resolverv1.GetSecretsResponse, error) {
	patternStr := req.GetPattern()
	resp, err := d.getSecrets(ctx, req, patternStr)
	d.logResolve(patternStr, err)
	return resp, err
}

func (d *DaemonResolver) getSecrets(
	ctx context.Context, req *resolverv1.GetSecretsRequest, patternStr string,
) (*resolverv1.GetSecretsResponse, error) {
	pattern, err := secrets.ParsePattern(patternStr)
	if err != nil {
		return nil, rpc.NewError(rpc.CodeInvalidArgument, fmt.Errorf("invalid pattern %q: %w", patternStr, err))
	}

	entry, ok := d.Registry.FindForPattern(pattern)
	if !ok {
		return nil, rpc.NewError(rpc.CodeNotFound, fmt.Errorf("no plugin registered for pattern %q", patternStr))
	}

	// No timeout: a helper may prompt.
	resp, err := entry.Handler.GetSecrets(ctx, req)
	if err != nil {
		return nil, err
	}
	// The plugin iterates a map, so without sorting "first match" is random.
	slices.SortFunc(resp.GetEnvelopes(), func(a, b *resolverv1.GetSecretsResponse_Envelope) int {
		return cmp.Compare(a.GetId(), b.GetId())
	})
	return resp, nil
}

func (d *DaemonResolver) logResolve(pattern string, err error) {
	entry := d.Logger.WithField("pattern", pattern)
	if err != nil {
		entry = entry.WithField("code", string(rpc.CodeOf(err))).WithError(err)
		switch rpc.CodeOf(err) {
		case rpc.CodeNotFound, rpc.CodeInvalidArgument, rpc.CodePermissionDenied:
			entry.Info("resolve failed")
		default:
			entry.Warn("resolve failed")
		}
		return
	}
	entry.Info("resolve")
}

// allowAllAuthorizer allows everything: the shim has no identity provider to consult.
type allowAllAuthorizer struct {
	logger *logrus.Entry
}

func (a allowAllAuthorizer) Authorize(
	_ context.Context, patterns ...secrets.Pattern,
) (clientresolver.AuthorizeResponse, error) {
	names := make([]string, 0, len(patterns))
	for _, p := range patterns {
		names = append(names, p.String())
	}
	a.logger.WithField("patterns", names).Info("authorize: allow")
	// Zero Expiry means the decision never expires.
	return clientresolver.AuthorizeResponse{Allow: true}, nil
}
