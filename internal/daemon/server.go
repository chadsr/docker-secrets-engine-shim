// Package daemon serves the secrets engine daemon API over local sockets.
package daemon

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/sirupsen/logrus"

	healthv1rpc "github.com/docker/secrets-engine/plugin/api/health/v1/healthv1rpc"
	pluginsv1rpc "github.com/docker/secrets-engine/plugin/api/plugins/v1/pluginsv1rpc"
	resolver "github.com/docker/secrets-engine/plugin/api/resolver"
	resolverv1rpc "github.com/docker/secrets-engine/plugin/api/resolver/v1/resolverv1rpc"
)

// Server serves the daemon API on a unix socket.
type Server struct {
	socketPath string
	Registry   *Registry
	Logger     *logrus.Entry
	version    string
	commitHash string
	date       string
	server     *http.Server
}

// NewServer returns a Server for socketPath.
func NewServer(socketPath, version, commitHash, date string) *Server {
	logger := logrus.WithField("component", "daemon")
	s := &Server{
		socketPath: socketPath,
		Registry:   NewRegistry(),
		Logger:     logger,
		version:    version,
		commitHash: commitHash,
		date:       date,
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	mux.Handle(healthv1rpc.NewVersionServiceHandler(
		&VersionService{Version: version, CommitHash: commitHash, Date: date},
	))

	mux.Handle(resolverv1rpc.NewResolverServiceHandler(
		&DaemonResolver{Registry: s.Registry, Logger: logger},
	))

	// `docker pass run` authorizes before resolving; the engine must serve this.
	mux.Handle(resolverv1rpc.NewAuthorizerServiceHandler(
		resolver.NewAuthorizerHandler(allowAllAuthorizer{logger: logger}),
	))

	mux.Handle(pluginsv1rpc.NewPluginManagementServiceHandler(
		&ManagementService{Registry: s.Registry},
	))

	// A peer that never finishes its headers must not hold a connection.
	s.server = &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	return s
}

// Listen binds the server socket and returns the listener without serving.
func (s *Server) Listen() (net.Listener, error) {
	return ListenUnix(s.socketPath)
}

// Serve serves l; only peers with the daemon's uid or root get through.
func (s *Server) Serve(l net.Listener) error {
	return s.server.Serve(NewPeerCredListener(l))
}

// ListenAndServe binds the socket and calls Serve.
func (s *Server) ListenAndServe() error {
	l, err := s.Listen()
	if err != nil {
		return err
	}
	return s.Serve(l)
}

// Shutdown stops accepting and lets running requests finish or ctx expire.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.server.Shutdown(ctx)
}

// Close closes the listeners and active connections immediately.
func (s *Server) Close() error {
	return s.server.Close()
}
