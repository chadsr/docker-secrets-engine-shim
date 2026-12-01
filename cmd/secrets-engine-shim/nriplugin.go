package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/containerd/nri/pkg/api"
	"github.com/containerd/nri/pkg/stub"
	"github.com/sirupsen/logrus"

	"github.com/chadsr/docker-secrets-engine-shim/internal/daemon"
	seclient "github.com/docker/secrets-engine/client"
	"github.com/docker/secrets-engine/secrets"
)

const (
	sePrefix    = "se://"
	nriConfFile = "/etc/docker/nri/conf.d/" + cmdNRIPlugin + ".conf"

	// nriResolveTimeout is slightly above the daemon's 30s plugin deadline so the daemon's error surfaces.
	nriResolveTimeout = 35 * time.Second
)

type nriPlugin struct {
	stub   stub.Stub
	client seclient.Client
}

func (p *nriPlugin) Configure(_ context.Context, cfg, runtime, version string) (stub.EventMask, error) {
	logrus.Infof("connected to %s/%s", runtime, version)

	uid := resolveUID(cfg, nriConfFile)

	socketPath := standaloneSocketPath(uid)
	client, err := seclient.New(
		seclient.WithDialContext(dialDaemon(uid, socketPath)),
		seclient.WithTimeout(nriResolveTimeout),
	)
	if err != nil {
		return 0, fmt.Errorf("creating secrets engine client: %w", err)
	}
	p.client = client

	logrus.Infof("secret resolution via daemon socket %s", socketPath)
	return 0, nil
}

// The client dials its base URL's address, so the socket path and the peer check ride in the dialer.
func dialDaemon(uid uint32, socketPath string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		return daemon.DialPeer(uid)(ctx, "unix", socketPath)
	}
}

func (p *nriPlugin) CreateContainer(
	ctx context.Context, _ *api.PodSandbox, ctr *api.Container,
) (*api.ContainerAdjustment, []*api.ContainerUpdate, error) {
	adjustment := &api.ContainerAdjustment{}

	if p.client == nil {
		return adjustment, nil, nil
	}

	for _, env := range ctr.GetEnv() {
		key, val, ok := strings.Cut(env, "=")
		if !ok {
			continue
		}
		name, found := strings.CutPrefix(val, sePrefix)
		if !found {
			continue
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

// resolveUID is the uid in the NRI config or conf file, else the plugin's own: rootless dockerd needs no file.
func resolveUID(cfgStr, confFile string) uint32 {
	data, _ := os.ReadFile(confFile)
	for _, s := range []string{cfgStr, string(data)} {
		if uid := uidFromConfigString(s); uid > 0 {
			return uid
		}
	}
	uid := uint32(os.Getuid())
	logrus.Warnf("no uid in the NRI config or %s; using own uid %d", confFile, uid)
	return uid
}

func uidFromConfigString(s string) uint32 {
	for _, line := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(k) != "uid" {
			continue
		}
		uid, err := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
		if err == nil && uid > 0 {
			return uint32(uid)
		}
	}
	return 0
}

func runNRIPlugin() {
	logrus.Infof("%s NRI plugin %s (%s)", engineName, version, commit)

	var (
		name   string
		idx    string
		socket string
	)

	flag.StringVar(&name, "name", "", "NRI plugin name")
	flag.StringVar(&idx, "idx", "", "NRI plugin index")
	flag.StringVar(&socket, "socket", "", "NRI plugin socket path")
	flag.Parse()

	p := &nriPlugin{}
	opts := []stub.Option{
		stub.WithOnClose(p.onClose),
		// Fail closed on timeout/conn errors; stay registered (nothing restarts us).
		stub.WithFailurePolicy(&api.FailurePolicy{FailRequest: true, KeepConnected: true}),
	}
	if name != "" {
		opts = append(opts, stub.WithPluginName(name))
	}
	if idx != "" {
		opts = append(opts, stub.WithPluginIdx(idx))
	}
	if socket != "" {
		opts = append(opts, stub.WithSocketPath(socket))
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
