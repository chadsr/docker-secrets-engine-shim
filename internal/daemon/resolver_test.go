package daemon

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	resolverv1 "github.com/docker/secrets-engine/client/api/resolver/v1"
	rpc "github.com/docker/secrets-engine/plugin/rpc"
	"github.com/docker/secrets-engine/secrets"
)

func discardLogger() *logrus.Entry {
	l := logrus.New()
	l.SetOutput(io.Discard)
	return l.WithField("component", "daemon-test")
}

// Clients map the rpc code to their message, so the code is what matters.
func TestDaemonResolver_GetSecrets_no_plugins(t *testing.T) {
	registry := NewRegistry()
	svc := &DaemonResolver{Registry: registry, Logger: discardLogger()}

	req := &resolverv1.GetSecretsRequest{}
	req.SetPattern("mysecret")

	_, err := svc.GetSecrets(t.Context(), req)
	assert.Equal(t, rpc.CodeNotFound, rpc.CodeOf(err))
}

func TestDaemonResolver_GetSecrets_invalid_pattern(t *testing.T) {
	registry := NewRegistry()
	svc := &DaemonResolver{Registry: registry, Logger: discardLogger()}

	req := &resolverv1.GetSecretsRequest{}
	req.SetPattern("!!!invalid!!!")

	_, err := svc.GetSecrets(t.Context(), req)
	assert.Equal(t, rpc.CodeInvalidArgument, rpc.CodeOf(err))
}

func TestDaemonResolver_GetSecrets_enforces_request_timeout(t *testing.T) {
	registry := NewRegistry()
	registry.Register("hang-plugin", "v0.0.0", secrets.MustParsePattern("**"), hangingService{})

	svc := &DaemonResolver{Registry: registry, Logger: discardLogger(), RequestTimeout: 50 * time.Millisecond}

	req := &resolverv1.GetSecretsRequest{}
	req.SetPattern("mysecret")

	start := time.Now()
	_, err := svc.GetSecrets(t.Context(), req)
	require.Error(t, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(start), 5*time.Second, "plugin call must be bounded by the request timeout")
}

// Without a request timeout only the caller's deadline ends a call: a helper may prompt.
func TestDaemonResolver_GetSecrets_waits_for_the_callers_deadline(t *testing.T) {
	registry := NewRegistry()
	registry.Register("hang-plugin", "v0.0.0", secrets.MustParsePattern("**"), hangingService{})

	svc := &DaemonResolver{Registry: registry, Logger: discardLogger()}

	req := &resolverv1.GetSecretsRequest{}
	req.SetPattern("mysecret")

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err := svc.GetSecrets(ctx, req)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
}

// Zero RequestTimeout adds no deadline of its own: a helper may prompt.
func TestDaemonResolver_withTimeout_without_RequestTimeout(t *testing.T) {
	ctx, cancel := (&DaemonResolver{}).withTimeout(t.Context())
	defer cancel()
	_, hasDeadline := ctx.Deadline()
	assert.False(t, hasDeadline)
}

// hangingService stands in for a plugin blocked on a credential helper.
type hangingService struct{}

func (hangingService) GetSecrets(
	ctx context.Context, _ *resolverv1.GetSecretsRequest,
) (*resolverv1.GetSecretsResponse, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// A plugin's store is a map, so its order is random: the daemon must not pass it on.
func TestDaemonResolver_GetSecrets_sorted_by_id(t *testing.T) {
	unsorted := &resolverv1.GetSecretsResponse{}
	for _, id := range []string{"db/prod", "db/dev", "db/a"} {
		e := &resolverv1.GetSecretsResponse_Envelope{}
		e.SetId(id)
		unsorted.SetEnvelopes(append(unsorted.GetEnvelopes(), e))
	}

	registry := NewRegistry()
	registry.Register("map-plugin", "v0.0.0", secrets.MustParsePattern("**"), cannedService{unsorted})
	svc := &DaemonResolver{Registry: registry, Logger: discardLogger()}

	req := &resolverv1.GetSecretsRequest{}
	req.SetPattern("db/*")
	resp, err := svc.GetSecrets(t.Context(), req)
	require.NoError(t, err)

	var ids []string
	for _, e := range resp.GetEnvelopes() {
		ids = append(ids, e.GetId())
	}
	assert.Equal(t, []string{"db/a", "db/dev", "db/prod"}, ids)
}

type cannedService struct {
	resp *resolverv1.GetSecretsResponse
}

func (s cannedService) GetSecrets(
	context.Context, *resolverv1.GetSecretsRequest,
) (*resolverv1.GetSecretsResponse, error) {
	return s.resp, nil
}
