package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/chadsr/docker-secrets-engine-shim/internal/credstore"
	"github.com/chadsr/docker-secrets-engine-shim/internal/daemon"
	"github.com/docker/secrets-engine/client"
	apiconfig "github.com/docker/secrets-engine/client/config"
	apiversion "github.com/docker/secrets-engine/client/version"
	"github.com/docker/secrets-engine/plugin"
	pluginapi "github.com/docker/secrets-engine/plugin/api"
	passplugin "github.com/docker/secrets-engine/plugins/pass"
	"github.com/docker/secrets-engine/plugins/pass/commands"
	"github.com/docker/secrets-engine/secrets"
	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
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
			ShortDescription: "Manage your local secrets",
		})
		return
	}

	if len(args) >= 1 && (args[0] == cmdPass || args[0] == cmdDockerPass) {
		args = args[1:]
	}

	logger := logrus.WithField("component", cmdDockerPass)

	if os.Getenv(pluginapi.PluginLaunchedByEngineVar) != "" {
		runPluginMode(logger)
		return
	}

	store := credstore.NewFromConfig()
	ctx := commands.WithStore(context.Background(), store)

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
		return flagError{fmt.Errorf("%w\n\nUsage:  %s\n\nRun '%s --help' for more information", err, usage, c.CommandPath())}
	})
	// The SDK defaults to Docker Desktop's socket; ours is the daemon's abstract one.
	socketPath := apiconfig.StandaloneSocketPath()
	socket := []commands.ClientOption{commands.WithSocketPath(socketPath)}
	run := mustCommand(commands.RunCommand(socket...))
	// run is the one command that trusts what the daemon sends.
	run.PreRunE = func(cmd *cobra.Command, _ []string) error {
		return checkDaemonPeer(cmd.Context(), socketPath, uint32(os.Getuid()))
	}
	root.AddCommand(
		mustCommand(commands.SetCommand(socket...)),
		mustCommand(commands.GetCommand(socket...)),
		commands.ListCommand(),
		mustCommand(commands.RmCommand(socket...)),
		run,
		commands.VersionCommand(commands.VersionInfo{Version: version, Commit: commit}),
		pluginsCommand(),
	)
	// The SDK's help text describes its keychain, binary values, metadata and Docker Desktop: none apply here.
	short := map[string]string{"ls": "List secrets", "rm": "Remove secrets"}
	for _, c := range root.Commands() {
		c.Long, c.Example = "", ""
		if f := c.Flags().Lookup("metadata"); f != nil {
			f.Hidden = true
		}
		if s := short[c.Name()]; s != "" {
			c.Short = s
		}
	}
	root.SetArgs(args)
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
		var flagErr flagError
		if errors.As(err, &flagErr) {
			os.Exit(125)
		}
		os.Exit(1)
	}
}

// flagError marks a flag error, which exits 125.
type flagError struct{ error }

// checkDaemonPeer fails only on a foreign listener: an unreachable daemon is the SDK's error to report.
func checkDaemonPeer(ctx context.Context, socketPath string, uid uint32) error {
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

func runPluginMode(logger *logrus.Entry) {
	store := credstore.NewFromConfig()
	pp, err := passplugin.NewPassPlugin(logger, store)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create pass plugin: %v\n", err)
		os.Exit(1)
	}

	stub, err := plugin.NewSecretsProvider(pp, plugin.Config{
		Version: apiversion.MustNewVersion(version),
		SecretsProviderConfig: &plugin.SecretsProviderConfig{
			Pattern: secrets.MustParsePattern("**"),
		},
		Logger: logger,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create plugin: %v\n", err)
		os.Exit(1)
	}

	if err := stub.Run(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "plugin exited: %v\n", err)
		os.Exit(1)
	}
}

func pluginsCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "plugins",
		Short: "Manage secrets engine plugins.",
	}
	cmd.AddCommand(
		pluginsListCommand(),
		pluginsEnableCommand(),
		pluginsDisableCommand(),
	)
	return cmd
}

func pluginsListCommand() *cobra.Command {
	return &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List registered secrets engine plugins.",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := client.New()
			if err != nil {
				return err
			}
			pm, err := client.PluginManagementFromClient(c)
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
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", p.Name, p.Version, p.RunStatus, pattern)
			}
			return w.Flush()
		},
	}
}

func pluginsEnableCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "enable <name>",
		Short: "Enable a secrets engine plugin.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := client.New()
			if err != nil {
				return err
			}
			pm, err := client.PluginManagementFromClient(c)
			if err != nil {
				return err
			}
			return pm.EnablePlugin(cmd.Context(), args[0])
		},
	}
}

func pluginsDisableCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "disable <name>",
		Short: "Disable a secrets engine plugin.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := client.New()
			if err != nil {
				return err
			}
			pm, err := client.PluginManagementFromClient(c)
			if err != nil {
				return err
			}
			return pm.DisablePlugin(cmd.Context(), args[0])
		},
	}
}
