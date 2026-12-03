package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"github.com/chadsr/docker-secrets-engine-shim/internal/credstore"
	"github.com/chadsr/docker-secrets-engine-shim/internal/daemon"
	apiconfig "github.com/docker/secrets-engine/client/config"
	apiversion "github.com/docker/secrets-engine/client/version"
	pluginresolver "github.com/docker/secrets-engine/plugin/api/resolver"
	passplugin "github.com/docker/secrets-engine/plugins/pass"
	"github.com/docker/secrets-engine/secrets"
)

func runDaemon() {
	root := newDaemonCommand()
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// Parsing runs before daemonMain, so --help and bad flags never touch a socket.
func newDaemonCommand() *cobra.Command {
	root := &cobra.Command{
		Use:               "docker-secrets-engine-shim",
		Short:             "Run the secrets engine shim daemon.",
		SilenceUsage:      true,
		SilenceErrors:     true,
		CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true},
		Args:              cobra.NoArgs,
		Version:           version,
	}
	root.SetVersionTemplate(fmt.Sprintf("docker-secrets-engine-shim %s (commit %s, built %s)\n", version, commit, date))
	root.Run = func(_ *cobra.Command, _ []string) { daemonMain() }
	return root
}

func daemonMain() {
	abstractSock := apiconfig.StandaloneSocketPath()
	fsSock := apiconfig.DesktopSocketPath()

	srv := daemon.NewServer(abstractSock, version, commit, date)
	logger := srv.Logger
	if err := harden(); err != nil {
		logger.WithError(err).Fatal("harden daemon process")
	}
	registerPassPlugin(logger, srv)

	// The abstract socket is exclusive: bind it first, so a second instance fails before the filesystem one.
	abstractListener, err := daemon.ListenUnix(abstractSock)
	if err != nil {
		logger.WithError(err).Fatal("could not bind abstract socket; is another instance already running?")
	}

	// Abstract socket: NRI plugin and `docker pass`. Filesystem socket: Docker MCP.
	fsListener, err := daemon.ListenUnix(fsSock)
	if err != nil {
		closeListeners(logger, abstractListener)
		logger.Fatalf("listening on %s: %v", fsSock, err)
	}
	if err := os.Chmod(fsSock, 0o600); err != nil {
		logger.Warnf("chmod %s: %v", fsSock, err)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	logger.Infof("listening on %s and %s", abstractSock, fsSock)
	if err := serveUntilStopped(srv, abstractListener, fsListener, sigCh); err != nil {
		logger.Fatal(err)
	}
}

// registerPassPlugin registers the built-in docker-pass plugin, served in-process.
func registerPassPlugin(logger *logrus.Entry, srv *daemon.Server) {
	// Clients drop plugins whose version does not parse.
	if _, err := apiversion.NewVersion(version); err != nil {
		logger.Fatalf("invalid version %q: %v", version, err)
	}
	pp, err := passplugin.NewPassPlugin(logger, credstore.NewFromConfig(""))
	if err != nil {
		logger.Fatalf("failed to create pass plugin: %v", err)
	}
	srv.Registry.Register(cmdDockerPass, version, secrets.MustParsePattern("**"), pluginresolver.NewResolverHandler(pp))
}

// serveUntilStopped serves both sockets until a signal, then lets running requests finish.
// An abstract-socket serve error is returned; a filesystem-socket one is only logged.
func serveUntilStopped(srv *daemon.Server, abstractListener, fsListener net.Listener, sigCh <-chan os.Signal) error {
	stopped := make(chan struct{})
	go func() {
		<-sigCh
		srv.Logger.Info("shutting down")
		closeListeners(srv.Logger, abstractListener, fsListener)
		drain(srv)
		close(stopped)
	}()
	go func() {
		if err := serveErr(srv.Serve(fsListener)); err != nil {
			srv.Logger.WithError(err).Error("filesystem socket serve loop died")
		}
	}()

	if err := serveErr(srv.Serve(abstractListener)); err != nil {
		closeListeners(srv.Logger, abstractListener, fsListener)
		_ = srv.Close()
		return err
	}
	<-stopped
	return nil
}

// closeListeners unlinks the socket files and ends the serve loops; an error means a listener was already closed.
func closeListeners(logger *logrus.Entry, listeners ...net.Listener) {
	for _, l := range listeners {
		if err := l.Close(); err != nil {
			logger.WithError(err).Debug("closing listener")
		}
	}
}

// drain caps graceful shutdown at two seconds, so a hung request cannot stall exit.
func drain(srv *daemon.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if srv.Shutdown(ctx) != nil {
		_ = srv.Close()
	}
}

// serveErr drops the errors a shutdown produces.
func serveErr(err error) error {
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// harden blocks the same-uid paths to secrets in memory: core dumps, ptrace and /proc/<pid>/mem.
func harden() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return err
	}
	return unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
}
