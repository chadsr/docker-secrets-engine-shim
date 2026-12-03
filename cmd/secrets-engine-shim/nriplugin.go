package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"
	"github.com/sirupsen/logrus"
	yaml "go.yaml.in/yaml/v3"

	"github.com/chadsr/docker-secrets-engine-shim/internal/daemon"
	seclient "github.com/docker/secrets-engine/client"
	"github.com/docker/secrets-engine/secrets"
)

const sePrefix = "se://"

// Characters the runtime cannot set in a container's environment.
const illegalEnvChars = `!@#$%^&*()-+=\{}[]|;:'",<>?/` + " "

var (
	errNotConfigured = errors.New("plugin not configured: cannot resolve se:// values")
	errEnvName       = errors.New("invalid environment variable name")
)

type nriPlugin struct {
	stub   stub.Stub
	client seclient.Client
}

func (p *nriPlugin) Configure(_ context.Context, cfg, runtime, version string) (stub.EventMask, error) {
	logrus.Infof("connected to %s/%s", runtime, version)

	// The runtime drops a plugin whose Configure fails, and se:// values would then pass as literals:
	// stay registered and fail closed per container instead.
	uid, err := configUID(cfg)
	if err != nil {
		logrus.Errorf("invalid NRI plugin config: %v", err)
		p.client = nil
		return 0, nil
	}

	socketPath := standaloneSocketPath(uid)
	client, err := seclient.New(seclient.WithDialContext(dialDaemon(uid, socketPath)))
	if err != nil {
		logrus.Errorf("creating secrets engine client: %v", err)
		p.client = nil
		return 0, nil
	}
	p.client = client

	logrus.Infof("secret resolution via daemon socket %s", socketPath)
	return 0, nil
}

// dialDaemon sees only the base URL's host, so the path and the peer check ride in the closure.
func dialDaemon(uid uint32, socketPath string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		return daemon.DialPeer(uid)(ctx, "unix", socketPath)
	}
}

func (p *nriPlugin) CreateContainer(
	ctx context.Context, _ *api.PodSandbox, ctr *api.Container,
) (*api.ContainerAdjustment, []*api.ContainerUpdate, error) {
	adjustment := &api.ContainerAdjustment{}

	for _, env := range ctr.GetEnv() {
		key, val, ok := strings.Cut(env, "=")
		if !ok {
			continue
		}
		name, found := strings.CutPrefix(val, sePrefix)
		if !found {
			continue
		}

		if strings.ContainsAny(key, illegalEnvChars) {
			return nil, nil, fmt.Errorf("container %s: resolving %s: %w", ctr.GetName(), key, errEnvName)
		}
		if p.client == nil {
			return nil, nil, fmt.Errorf("container %s: %w", ctr.GetName(), errNotConfigured)
		}

		resolved, err := p.resolve(ctx, name)
		if err != nil {
			return nil, nil, fmt.Errorf("container %s: %w", ctr.GetName(), err)
		}

		adjustment.RemoveEnv(key)
		adjustment.AddEnv(key, resolved)
	}

	if len(adjustment.Env) > 0 {
		logrus.Debugf("container %s: resolved %d secret(s)", ctr.GetName(), len(adjustment.Env)/2)
	}
	return adjustment, nil, nil
}

func (p *nriPlugin) resolve(ctx context.Context, name string) (string, error) {
	pattern, err := seclient.ParsePattern(name)
	if err != nil {
		return "", fmt.Errorf("invalid se://%s: %w", name, err)
	}

	// The runtime's request deadline bounds this call: a stuck daemon fails at that deadline.
	envelopes, err := p.client.GetSecrets(ctx, pattern)
	if err != nil {
		return "", fmt.Errorf("resolving se://%s: %w", name, err)
	}

	if len(envelopes) == 0 {
		return "", fmt.Errorf("se://%s: %w", name, secrets.ErrNotFound)
	}
	// First match wins.
	return string(envelopes[0].Value), nil
}

func (p *nriPlugin) onClose() {
	logrus.Info("connection to runtime lost, exiting")
	os.Exit(1)
}

func standaloneSocketPath(uid uint32) string {
	return fmt.Sprintf("@docker-secrets-engine/%d/daemon.sock", uid)
}

// configUID returns the uid whose daemon resolves se:// values: its own when none is given; other keys are errors.
func configUID(cfg string) (uint32, error) {
	if strings.TrimSpace(cfg) == "" {
		return daemon.OwnUID(), nil
	}
	var c struct {
		UID *uint32 `yaml:"uid"`
	}
	dec := yaml.NewDecoder(strings.NewReader(cfg))
	dec.KnownFields(true)
	// io.EOF: the file holds only comments, which is no config at all.
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return 0, fmt.Errorf("parse NRI plugin config: %w", err)
	}
	if c.UID == nil {
		return daemon.OwnUID(), nil
	}
	return *c.UID, nil
}

func runNRIPlugin() {
	logrus.Infof("%s NRI plugin %s (%s)", engineName, version, commit)

	p := &nriPlugin{}
	opts := []stub.Option{
		stub.WithOnClose(p.onClose),
		// Fail closed on timeout/conn errors; stay registered (nothing restarts us).
		stub.WithFailurePolicy(&api.FailurePolicy{FailRequest: true, KeepConnected: true}),
	}

	var err error
	if p.stub, err = stub.New(p, opts...); err != nil {
		logrus.Fatalf("failed to create NRI stub: %v", err)
	}

	if err = p.stub.Run(context.Background()); err != nil {
		logrus.Errorf("plugin exited: %v", err)
		os.Exit(1)
	}
}
