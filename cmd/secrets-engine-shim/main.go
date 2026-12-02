// Command docker-secrets-engine-shim is a multicall binary:
// the daemon, the docker-pass CLI plugin, and the dockerd NRI plugin.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sirupsen/logrus"
)

// Overwritten at build by -ldflags -X (Makefile); the defaults are what go build and go test see.
var (
	version = "v0.0.0"
	commit  = "unknown"
	date    = "unknown"
)

const (
	engineName    = "secrets-engine-shim"
	cmdDaemon     = "docker-secrets-engine-shim"
	cmdDockerPass = "docker-pass"
	cmdPass       = "pass"
	cmdNRIPlugin  = "10-secrets-engine"
)

func main() {
	logrus.SetFormatter(&logrus.TextFormatter{PadLevelText: true})
	if lvl, err := logrus.ParseLevel(os.Getenv("SECRETS_ENGINE_SHIM_LOG_LEVEL")); err == nil {
		logrus.SetLevel(lvl)
	}

	name := filepath.Base(os.Args[0])
	if run := dispatch(name); run != nil {
		run()
		return
	}
	fmt.Fprintf(os.Stderr, "unknown runtime: %s\n", name)
	os.Exit(1)
}

func dispatch(name string) func() {
	// The last extension is dropped, so a copy like docker-pass.bak keeps its role.
	name = strings.TrimSuffix(name, filepath.Ext(name))
	switch name {
	case cmdDockerPass, cmdPass:
		return runDockerPass
	case cmdNRIPlugin:
		return runNRIPlugin
	case cmdDaemon:
		return runDaemon
	}
	return nil
}
