package daemon

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	resolverv1 "github.com/docker/secrets-engine/client/api/resolver/v1"
	resolverv1rpc "github.com/docker/secrets-engine/plugin/api/resolver/v1/resolverv1rpc"
	"github.com/docker/secrets-engine/secrets"
)

func discardLogger() *logrus.Entry {
	l := logrus.New()
	l.SetOutput(io.Discard)
	return l.WithField("component", "daemon-test")
}

func TestDaemonResolver_GetSecrets_no_plugins(t *testing.T) {
	registry := NewRegistry()
	svc := &DaemonResolver{Registry: registry, Logger: discardLogger()}

	req := &resolverv1.GetSecretsRequest{}
	req.SetPattern("mysecret")

	_, err := svc.GetSecrets(t.Context(), req)
	assert.Error(t, err)
}

func TestDaemonResolver_GetSecrets_plugin_not_connected(t *testing.T) {
	registry := NewRegistry()
	pattern := secrets.MustParsePattern("**")
	registry.Register("test-plugin", "v1.0.0", pattern, nil)

	svc := &DaemonResolver{Registry: registry, Logger: discardLogger()}

	req := &resolverv1.GetSecretsRequest{}
	req.SetPattern("mysecret")

	_, err := svc.GetSecrets(t.Context(), req)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no connection")
}

func TestDaemonResolver_GetSecrets_invalid_pattern(t *testing.T) {
	registry := NewRegistry()
	svc := &DaemonResolver{Registry: registry, Logger: discardLogger()}

	req := &resolverv1.GetSecretsRequest{}
	req.SetPattern("!!!invalid!!!")

	_, err := svc.GetSecrets(t.Context(), req)
	require.Error(t, err)
}

func TestDaemonResolver_GetSecrets_enforces_request_timeout(t *testing.T) {
	registry := NewRegistry()
	hanging := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		}),
	}
	registry.Register("hang-plugin", "v1.0.0", secrets.MustParsePattern("**"), hanging)

	svc := &DaemonResolver{Registry: registry, Logger: discardLogger(), RequestTimeout: 50 * time.Millisecond}

	req := &resolverv1.GetSecretsRequest{}
	req.SetPattern("mysecret")

	start := time.Now()
	_, err := svc.GetSecrets(t.Context(), req)
	require.Error(t, err)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(start), 5*time.Second, "plugin call must be bounded by the request timeout")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A plugin's store is a map, so its order is random: the daemon must not pass it on.
func TestDaemonResolver_GetSecrets_sorted_by_id(t *testing.T) {
	unsorted := &resolverv1.GetSecretsResponse{}
	for _, id := range []string{"db/prod", "db/dev", "db/a"} {
		e := &resolverv1.GetSecretsResponse_Envelope{}
		e.SetId(id)
		unsorted.SetEnvelopes(append(unsorted.GetEnvelopes(), e))
	}
	mux := http.NewServeMux()
	mux.Handle(resolverv1rpc.NewResolverServiceHandler(cannedService{unsorted}))
	plugin := httptest.NewServer(mux)
	t.Cleanup(plugin.Close)
	// The SDK client dials the base URL's host; route it to the test server.
	client := plugin.Client()
	client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r.URL.Host = plugin.Listener.Addr().String()
		return http.DefaultTransport.RoundTrip(r)
	})

	registry := NewRegistry()
	registry.Register("map-plugin", "v1.0.0", secrets.MustParsePattern("**"), client)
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
