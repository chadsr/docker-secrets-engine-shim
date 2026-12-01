package daemon

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	clientresolver "github.com/docker/secrets-engine/client/api/resolver"
	rpc "github.com/docker/secrets-engine/plugin/rpc"
	"github.com/sirupsen/logrus"

	resolverv1 "github.com/docker/secrets-engine/client/api/resolver/v1"
	resolverv1rpc "github.com/docker/secrets-engine/plugin/api/resolver/v1/resolverv1rpc"
	"github.com/docker/secrets-engine/secrets"
)

type DaemonResolver struct {
	Registry *Registry
	Logger   *logrus.Entry
	// RequestTimeout bounds each daemon-to-plugin call; zero means defaultRequestTimeout.
	RequestTimeout time.Duration
}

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

	if entry.Client == nil {
		return nil, rpc.NewError(rpc.CodeUnavailable, fmt.Errorf("plugin %q has no connection", entry.Name))
	}

	// Bound the plugin call so a stuck plugin can't hang resolution.
	ctx, cancel := context.WithTimeout(ctx, d.requestTimeout())
	defer cancel()

	client := resolverv1rpc.NewResolverServiceClient(entry.Client, "http://unix")
	resp, err := client.GetSecrets(ctx, req)
	if err != nil {
		return nil, err
	}
	// The plugin's store is a map: unsorted, "first match wins" picks at random.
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

func (d *DaemonResolver) requestTimeout() time.Duration {
	if d.RequestTimeout > 0 {
		return d.RequestTimeout
	}
	return defaultRequestTimeout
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
