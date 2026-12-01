package daemon

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	apiversion "github.com/docker/secrets-engine/client/version"
	registerapi "github.com/docker/secrets-engine/plugin/api/plugins/v1"
	rpc "github.com/docker/secrets-engine/plugin/rpc"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/docker/secrets-engine/secrets"
)

const defaultRequestTimeout = 30 * time.Second

type RegistrationService struct {
	Registry   *Registry
	EngineName string
	Version    string
}

func (s *RegistrationService) RegisterPlugin(
	ctx context.Context, req *registerapi.RegisterPluginRequest,
) (*registerapi.RegisterPluginResponse, error) {
	name := req.GetName()
	if _, err := apiversion.NewName(name); err != nil {
		return nil, rpc.NewError(rpc.CodeInvalidArgument, fmt.Errorf("invalid plugin name %q: %w", name, err))
	}

	// The official client drops plugins whose version does not parse, so reject bad versions at the door.
	version := req.GetVersion()
	if _, err := apiversion.NewVersion(version); err != nil {
		return nil, rpc.NewError(rpc.CodeInvalidArgument, fmt.Errorf("invalid plugin version %q: %w", version, err))
	}

	sp := req.GetSecretsProvider()
	if sp == nil {
		return nil, rpc.NewError(rpc.CodeInvalidArgument, fmt.Errorf("only secrets-provider plugins are supported"))
	}

	pattern, err := secrets.ParsePattern(sp.GetPattern())
	if err != nil {
		return nil, rpc.NewError(rpc.CodeInvalidArgument, fmt.Errorf("invalid pattern %q: %w", sp.GetPattern(), err))
	}

	// Bind the registration to the plugin connection it arrived on.
	client, err := pluginClientFromContext(ctx)
	if err != nil {
		return nil, rpc.NewError(rpc.CodeFailedPrecondition, err)
	}

	s.Registry.Register(name, version, pattern, client)

	resp := &registerapi.RegisterPluginResponse{}
	resp.SetEngineName(s.EngineName)
	resp.SetEngineVersion(s.Version)
	resp.SetRequestTimeout(durationpb.New(defaultRequestTimeout))
	return resp, nil
}

// pluginClientKey keys the per-connection plugin client in request contexts.
type pluginClientKey struct{}

func pluginClientFromContext(ctx context.Context) (*http.Client, error) {
	ref, ok := ctx.Value(pluginClientKey{}).(*PluginClientRef)
	if !ok {
		return nil, errors.New("plugin registration must arrive over a plugin IPC connection")
	}
	if c := ref.Get(); c != nil {
		return c, nil
	}
	return nil, errors.New("plugin IPC client is not ready")
}
