package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"sync/atomic"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/chadsr/docker-secrets-engine-shim/internal/credstore"
	"github.com/chadsr/docker-secrets-engine-shim/internal/daemon"
	"github.com/docker/secrets-engine/client"
	apiconfig "github.com/docker/secrets-engine/client/config"
	"github.com/docker/secrets-engine/plugins/pass/commands"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

type pluginMetadata struct {
	SchemaVersion    string `json:"SchemaVersion"`
	Vendor           string `json:"Vendor"`
	Version          string `json:"Version"`
	ShortDescription string `json:"ShortDescription"`
}

func runDockerPass() {
	args := os.Args[1:]
	if len(args) >= 1 && args[0] == "docker-cli-plugin-metadata" {
		_ = json.NewEncoder(os.Stdout).Encode(pluginMetadata{
			SchemaVersion:    "0.1.0",
			Vendor:           engineName,
			Version:          version,
			ShortDescription: "Docker Pass Secrets Manager Plugin (unofficial shim)",
		})
		return
	}

	rest, configDir := dockerArgs(args)
	args = stripPass(rest)

	store := credstore.NewFromConfig(configDir)
	var interrupted atomic.Int64
	ctx, cancel := context.WithCancel(context.Background())
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		interrupted.Store(128 + int64((<-sigs).(syscall.Signal)))
		// Back to the default after the first signal, so a second one kills us.
		signal.Stop(sigs)
		cancel()
	}()
	ctx = commands.WithStore(ctx, store)

	// The SDK defaults to Docker Desktop's socket; ours is the daemon's abstract one.
	root := newPassRoot(apiconfig.StandaloneSocketPath(), daemon.OwnUID())
	root.SetArgs(args)
	if err := root.ExecuteContext(ctx); err != nil {
		var childErr *commands.ExitCodeError
		if errors.As(err, &childErr) {
			// A failed or interrupted run child has already printed its errors.
			os.Exit(exitCode(err))
		}
		// An interrupt exits 128 + the signal, printing nothing.
		if code := interrupted.Load(); code != 0 {
			os.Exit(int(code))
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(exitCode(err))
	}
}

// newPassRoot builds the `docker pass` commands, which trust the daemon at socketPath only when it runs as uid.
// The abstract name can be bound by another user, so every command that dials it checks the listener first.
func newPassRoot(socketPath string, uid uint32) *cobra.Command {
	root := &cobra.Command{
		Use:               "pass",
		Short:             "Manage your local secrets",
		SilenceUsage:      true,
		SilenceErrors:     true,
		CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true},
		// The display name puts "docker pass" in usage lines and command paths.
		Annotations: map[string]string{cobra.CommandDisplayNameAnnotation: "docker pass"},
		// An unknown command prints the help and exits 0.
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	// cmd.Println defaults to stderr; output belongs on stdout.
	root.SetOut(os.Stdout)
	root.SetHelpCommand(&cobra.Command{Hidden: true})
	// Flag errors print the usage, without [flags], and exit 125.
	root.SetFlagErrorFunc(func(c *cobra.Command, err error) error {
		usage := c.DisplayName()
		if c.HasParent() {
			usage = c.Parent().CommandPath() + " " + c.Use
		}
		return flagUsage(err, usage, c.CommandPath())
	})
	socket := []commands.ClientOption{commands.WithSocketPath(socketPath)}
	set, get, rm :=
		mustCommand(commands.SetCommand(socket...)),
		mustCommand(commands.GetCommand(socket...)),
		mustCommand(commands.RmCommand(socket...))
	run := mustCommand(commands.RunCommand(socket...))
	for _, c := range []*cobra.Command{set, get, rm, run} {
		c.PreRunE = func(cmd *cobra.Command, _ []string) error {
			return checkDaemonPeer(cmd.Context(), socketPath, uid)
		}
	}
	root.AddCommand(
		set,
		get,
		commands.ListCommand(),
		rm,
		run,
		commands.VersionCommand(commands.VersionInfo{Version: version, Commit: commit}),
		pluginsCommand(socketPath, uid),
	)
	// The SDK's help text describes its keychain, binary values, metadata and Docker Desktop: none apply here.
	short := map[string]string{"get": "Get a secret", "ls": "List secrets", "rm": "Remove secrets"}
	for _, c := range root.Commands() {
		c.Long, c.Example = "", ""
		if f := c.Flags().Lookup("metadata"); f != nil {
			f.Hidden = true
		}
		if s := short[c.Name()]; s != "" {
			c.Short = s
		}
	}
	return root
}

// dockerArgs consumes the docker CLI's global options ahead of `pass`; `--config` comes back as a directory for the
// store, not as DOCKER_CONFIG, which `run`'s child would inherit.
// The list mirrors docker/cli `cli/flags/options.go` by hand: importing it would pull in the docker client.
func dockerArgs(args []string) ([]string, string) {
	global := pflag.NewFlagSet("docker", pflag.ContinueOnError)
	global.SetInterspersed(false)
	global.SetOutput(io.Discard)
	global.BoolP("help", "h", false, "")
	global.String("config", "", "")
	global.BoolP("debug", "D", false, "")
	global.StringP("log-level", "l", "", "")
	global.StringP("context", "c", "", "")
	global.StringP("host", "H", "", "")
	global.Bool("tls", false, "")
	global.Bool("tlsverify", false, "")
	global.String("tlscacert", "", "")
	global.String("tlscert", "", "")
	global.String("tlskey", "", "")

	if err := global.Parse(args); err != nil {
		fmt.Fprintln(os.Stderr, flagUsage(err, "docker pass", "docker pass"))
		os.Exit(125)
	}
	configDir := ""
	if global.Changed("config") {
		configDir, _ = global.GetString("config")
	}
	rest := global.Args()
	if help, _ := global.GetBool("help"); help {
		// Ahead of any `--`: behind one, `rm -- NAME --help` would delete NAME.
		i := slices.Index(rest, "--")
		if i < 0 {
			i = len(rest)
		}
		rest = slices.Insert(rest, i, "--help")
	}
	return rest, configDir
}

// stripPass drops the `pass` token the docker CLI forwards, also in its `__complete` calls.
func stripPass(args []string) []string {
	if len(args) == 0 {
		return args
	}
	completion := args[0] == cobra.ShellCompRequestCmd || args[0] == cobra.ShellCompNoDescRequestCmd
	if len(args) >= 2 && completion && (args[1] == cmdPass || args[1] == cmdDockerPass) {
		return append(args[:1], args[2:]...)
	}
	if args[0] == cmdPass || args[0] == cmdDockerPass {
		return args[1:]
	}
	return args
}

// exitCode returns 125 for a flag error, the child's status for a failed `run`, else 1.
func exitCode(err error) int {
	var flagErr flagError
	var childErr *commands.ExitCodeError
	switch {
	case errors.As(err, &flagErr):
		return 125
	case errors.As(err, &childErr):
		return childErr.Code
	}
	return 1
}

// flagError marks a flag error, which exits 125.
type flagError struct{ error }

// flagUsage adds the usage line and the help hint to a flag error.
func flagUsage(err error, usage, path string) error {
	return flagError{fmt.Errorf("%w\n\nUsage:  %s\n\nRun '%s --help' for more information", err, usage, path)}
}

// peerCheckTimeout keeps a daemon that stopped accepting from hanging commands that need none.
const peerCheckTimeout = time.Second

// checkDaemonPeer fails only on a foreign listener: an unreachable daemon is the SDK's error to report.
func checkDaemonPeer(ctx context.Context, socketPath string, uid uint32) error {
	ctx, cancel := context.WithTimeout(ctx, peerCheckTimeout)
	defer cancel()
	switch conn, err := daemon.DialPeer(uid)(ctx, "unix", socketPath); {
	case errors.Is(err, daemon.ErrUntrustedPeer):
		return err
	case err == nil:
		return conn.Close()
	}
	return nil
}

func mustCommand(cmd *cobra.Command, err error) *cobra.Command {
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create pass command: %v\n", err)
		os.Exit(1)
	}
	return cmd
}

// pluginManagement returns the management client on the daemon's socket, trusted only when it runs as uid.
func pluginManagement(socketPath string, uid uint32) (client.PluginManagement, error) {
	c, err := client.New(client.WithDialContext(dialDaemon(uid, socketPath)))
	if err != nil {
		return nil, err
	}
	return client.PluginManagementFromClient(c)
}

func pluginsCommand(socketPath string, uid uint32) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "plugins",
		Short: "Manage secrets engine plugins.",
	}
	cmd.AddCommand(
		pluginsListCommand(socketPath, uid),
		pluginsEnableCommand(socketPath, uid),
		pluginsDisableCommand(socketPath, uid),
	)
	return cmd
}

func pluginsListCommand(socketPath string, uid uint32) *cobra.Command {
	return &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List registered secrets engine plugins.",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pm, err := pluginManagement(socketPath, uid)
			if err != nil {
				return err
			}
			plugins, err := pm.ListPlugins(cmd.Context())
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			for _, p := range plugins {
				pattern := ""
				if p.SecretsProvider != nil {
					pattern = p.SecretsProvider.Pattern.String()
				}
				if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", p.Name, p.Version, p.RunStatus, pattern); err != nil {
					return err
				}
			}
			return w.Flush()
		},
	}
}

func pluginsEnableCommand(socketPath string, uid uint32) *cobra.Command {
	return &cobra.Command{
		Use:   "enable <name>",
		Short: "Enable a secrets engine plugin.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pm, err := pluginManagement(socketPath, uid)
			if err != nil {
				return err
			}
			if err := pm.EnablePlugin(cmd.Context(), args[0]); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Plugin %q enabled.\n", args[0])
			return err
		},
	}
}

func pluginsDisableCommand(socketPath string, uid uint32) *cobra.Command {
	return &cobra.Command{
		Use:   "disable <name>",
		Short: "Disable a secrets engine plugin.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pm, err := pluginManagement(socketPath, uid)
			if err != nil {
				return err
			}
			if err := pm.DisablePlugin(cmd.Context(), args[0]); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Plugin %q disabled.\n", args[0])
			return err
		},
	}
}
