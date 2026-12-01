// Package fakehelper is a test double for the docker-credential-helpers binary protocol, backed by a JSON state file.
// The action is argv[1]; the payload arrives on stdin.
//
// Environment:
//
//	FAKE_HELPER_STATE         path to the JSON state file (required)
//	FAKE_HELPER_PREFIX        list returns keys prefixed with "Registry credentials for "
//	FAKE_HELPER_ERASE_MISSING erasing an unknown key fails, like docker-credential-pass
//	FAKE_HELPER_GET_FAIL      space-separated keys whose get fails
package fakehelper

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

const notFoundMessage = "credentials not found in native keychain"

// FastExit is the GORACE value that stops re-exec'd test binaries sleeping a second at exit.
const FastExit = "atexit_sleep_ms=0"

// RuntimeEnv is what a re-exec'd test binary needs: FastExit, and a directory for go test -cover,
// whose exit hook otherwise warns on stderr.
func RuntimeEnv(t testing.TB) []string {
	return []string{"GORACE=" + FastExit, "GOCOVERDIR=" + t.TempDir()}
}

type entry struct {
	Username string `json:"Username"`
	Secret   string `json:"Secret"`
}

// Run serves one helper request and returns the process exit code.
func Run() int {
	state := os.Getenv("FAKE_HELPER_STATE")
	if state == "" {
		fmt.Fprintln(os.Stderr, "FAKE_HELPER_STATE not set")
		return 1
	}

	creds := map[string]entry{}
	if data, err := os.ReadFile(state); err == nil {
		if err := json.Unmarshal(data, &creds); err != nil {
			fmt.Fprintf(os.Stderr, "corrupt state: %v\n", err)
			return 1
		}
	}

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	var rest strings.Builder
	for scanner.Scan() {
		rest.WriteString(scanner.Text())
		rest.WriteString("\n")
	}

	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "missing action argument")
		return 1
	}
	action := os.Args[1]

	switch action {
	case "store":
		var c struct {
			ServerURL string `json:"ServerURL"`
			Username  string `json:"Username"`
			Secret    string `json:"Secret"`
		}
		if err := json.Unmarshal([]byte(rest.String()), &c); err != nil {
			fmt.Fprintf(os.Stderr, "invalid store payload: %v\n", err)
			return 1
		}
		creds[c.ServerURL] = entry{Username: c.Username, Secret: c.Secret}
		return save(state, creds)
	case "get":
		url := strings.TrimSpace(rest.String())
		if _, ok := creds[url]; ok && slices.Contains(strings.Fields(os.Getenv("FAKE_HELPER_GET_FAIL")), url) {
			fmt.Println("simulated failure")
			return 1
		}
		e, ok := creds[url]
		if !ok {
			fmt.Println(notFoundMessage)
			return 1
		}
		return writeJSON(struct {
			ServerURL string `json:"ServerURL"`
			Username  string `json:"Username"`
			Secret    string `json:"Secret"`
		}{url, e.Username, e.Secret})
	case "erase":
		url := strings.TrimSpace(rest.String())
		if _, ok := creds[url]; !ok && os.Getenv("FAKE_HELPER_ERASE_MISSING") != "" {
			fmt.Printf("Error: %s is not in the password store.\n", url)
			return 1
		}
		delete(creds, url)
		return save(state, creds)
	case "list":
		out := map[string]string{}
		for url, e := range creds {
			key := url
			if os.Getenv("FAKE_HELPER_PREFIX") != "" {
				key = "Registry credentials for " + url
			}
			out[key] = e.Username
		}
		return writeJSON(out)
	default:
		fmt.Fprintf(os.Stderr, "unknown action %q\n", action)
		return 1
	}
}

func writeJSON(v any) int {
	if err := json.NewEncoder(os.Stdout).Encode(v); err != nil {
		fmt.Fprintf(os.Stderr, "encode response: %v\n", err)
		return 1
	}
	return 0
}

func save(path string, creds map[string]entry) int {
	data, err := json.Marshal(creds)
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal state: %v\n", err)
		return 1
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write state: %v\n", err)
		return 1
	}
	return 0
}
