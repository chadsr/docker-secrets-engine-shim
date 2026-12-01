package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"github.com/chadsr/docker-secrets-engine-shim/internal/daemon"
	apiconfig "github.com/docker/secrets-engine/client/config"
	pluginapi "github.com/docker/secrets-engine/plugin/api"
	"github.com/docker/secrets-engine/plugin/ipc"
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

	srv := daemon.NewServer(abstractSock, engineName, version, commit, date)
	logger := srv.Logger
	if err := harden(); err != nil {
		logger.WithError(err).Fatal("harden daemon process")
	}

	// The abstract socket is exclusive: bind it first, so a second instance fails before the filesystem one.
	abstractListener, err := daemon.ListenUnix(abstractSock)
	if err != nil {
		logger.WithError(err).Fatal("could not bind abstract socket; is another instance already running?")
	}

	// Abstract socket: NRI plugin and `docker pass`. Filesystem socket: mcp-gateway.
	fsListener, err := daemon.ListenUnix(fsSock)
	if err != nil {
		abstractListener.Close()
		logger.Fatalf("listening on %s: %v", fsSock, err)
	}
	if err := os.Chmod(fsSock, 0o600); err != nil {
		logger.Warnf("chmod %s: %v", fsSock, err)
	}
	go func() {
		if err := serveErr(srv.Serve(fsListener)); err != nil {
			logger.WithError(err).Error("filesystem socket serve loop died")
		}
	}()

	_, pluginEnded, err := startPlugin(logger, srv)
	if err != nil {
		abstractListener.Close()
		fsListener.Close()
		srv.Close()
		logger.Fatalf("could not start docker-pass plugin: %v", err)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	logger.Infof("listening on %s and %s", abstractSock, fsSock)
	if err := serveUntilStopped(srv, abstractListener, fsListener, sigCh, pluginEnded); err != nil {
		logger.Fatal(err)
	}
}

// serveUntilStopped returns nil on a signal or on a stop that killed the plugin, and an error on any other
// plugin end, so the daemon exits 1 and the unit restarts it.
func serveUntilStopped(
	srv *daemon.Server, abstractListener, fsListener net.Listener, sigCh <-chan os.Signal, pluginEnded <-chan error,
) error {
	cause := make(chan error, 1)
	go func() {
		var err error
		select {
		case <-sigCh:
		case err = <-pluginEnded: // nil when a stop signaled the plugin
		}
		if err == nil {
			srv.Logger.Info("shutting down")
		}
		// Closing the listeners unlinks the socket files.
		abstractListener.Close()
		fsListener.Close()
		srv.Close()
		cause <- err
	}()

	if err := serveErr(srv.Serve(abstractListener)); err != nil {
		return err
	}
	return <-cause
}

// serveErr drops the errors a shutdown produces.
func serveErr(err error) error {
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// harden: no core dumps, no ptrace or /proc/<pid>/mem.
func harden() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return err
	}
	return unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
}

// startPlugin spawns this binary as the docker-pass plugin subprocess.
// The channel reports how the plugin ended: nil when a stop signaled it, an error otherwise.
func startPlugin(logger *logrus.Entry, srv *daemon.Server) (*exec.Cmd, <-chan error, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, nil, fmt.Errorf("resolving executable path: %w", err)
	}

	cmd := exec.Command(self)
	// argv[0] selects docker-pass mode in the multicall dispatch.
	cmd.Args[0] = cmdDockerPass

	localConn, fdWrapper, err := ipc.NewConnectionPair(cmd)
	if err != nil {
		return nil, nil, fmt.Errorf("creating connection pair: %w", err)
	}

	launchCfg := ipc.PluginConfigFromEngine{
		Name:                cmdDockerPass,
		RegistrationTimeout: 10 * time.Second,
		Custom:              fdWrapper.ToCustomCfg(),
	}
	cfgStr, err := launchCfg.ToString()
	if err != nil {
		return nil, nil, fmt.Errorf("marshaling plugin config: %w", err)
	}
	cmd.Env = append(os.Environ(), pluginapi.PluginLaunchedByEngineVar+"="+cfgStr)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("starting plugin subprocess: %w", err)
	}

	ended := make(chan error, 1)
	go func() {
		ref := &daemon.PluginClientRef{}
		closer, client, err := ipc.NewServerIPC(logger, localConn, daemon.TagPluginClient(srv.Mux(), ref), nil)
		if err != nil {
			logger.WithError(err).Error("plugin IPC setup error")
			ended <- err
			return
		}
		ref.Set(client)

		state, _ := cmd.Process.Wait()
		closer.Close()
		srv.Registry.Unregister(cmdDockerPass)
		ws, _ := state.Sys().(syscall.WaitStatus)
		ended <- exitCause(ws)
	}()

	logger.Infof("started docker-pass plugin (pid %d)", cmd.Process.Pid)
	return cmd, ended, nil
}

// exitCause: a stop signals the whole cgroup, so the plugin can be seen dying before the daemon's own signal.
func exitCause(ws syscall.WaitStatus) error {
	if ws.Signaled() && (ws.Signal() == syscall.SIGTERM || ws.Signal() == syscall.SIGINT) {
		return nil
	}
	return errors.New("docker-pass plugin stopped")
}
