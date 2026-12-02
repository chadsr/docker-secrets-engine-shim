// Package fakehelper is a test double for the docker-credential-helpers binary protocol, backed by a JSON state file.
// The action is argv[1]; the payload arrives on stdin.
//
// Environment:
//
//	FAKE_HELPER_STATE         path to the JSON state file (required)
//	FAKE_HELPER_PREFIX        list returns keys prefixed with "Registry credentials for "
//	FAKE_HELPER_ERASE_MISSING erasing an unknown key fails, like docker-credential-pass
//	FAKE_HELPER_ERASE_FAIL    space-separated keys whose erase fails
//	FAKE_HELPER_GET_FAIL      space-separated keys whose get fails
//	FAKE_HELPER_GET_DIE_AFTER get writes the response, then exits 1, like a helper killed mid-reply
//	FAKE_HELPER_SLEEP_MS      sleeps before answering, like a helper blocked on a prompt
//	FAKE_HELPER_CHILD_SLEEP_MS forks a child holding the helper's stdout open for this long
package fakehelper

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const notFoundMessage = "credentials not found in native keychain"

// FastExit is the GORACE value that stops re-exec'd test binaries sleeping a second at exit.
const FastExit = "atexit_sleep_ms=0"

// RuntimeEnv returns what a re-exec'd test binary needs: FastExit, and a directory for go test -cover,
// which warns on stderr without one.
func RuntimeEnv(t testing.TB) []string {
	return []string{"GORACE=" + FastExit, "GOCOVERDIR=" + t.TempDir()}
}

type entry struct {
	Username string `json:"Username"`
	Secret   string `json:"Secret"`
}

// MarshalJSON spells out the default marshalling, as gosec G117 requires.
func (e entry) MarshalJSON() ([]byte, error) {
	type wire entry
	return json.Marshal(wire(e))
}

// Run serves one helper request and returns the process exit code.
func Run() int {
	state := os.Getenv("FAKE_HELPER_STATE")
	if state == "" {
		fmt.Fprintln(os.Stderr, "FAKE_HELPER_STATE not set")
		return 1
	}
	root, err := os.OpenRoot(filepath.Dir(state))
	if err != nil {
		fmt.Fprintf(os.Stderr, "open state directory: %v\n", err)
		return 1
	}
	defer func() { _ = root.Close() }()
	name := filepath.Base(state)

	creds := map[string]entry{}
	if data, err := root.ReadFile(name); err == nil {
		if err := json.Unmarshal(data, &creds); err != nil {
			fmt.Fprintf(os.Stderr, "corrupt state: %v\n", err)
			return 1
		}
	}

	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "missing action argument")
		return 1
	}
	action := os.Args[1]
	if action == "sleep" {
		// The child that fork starts.
		if len(os.Args) < 3 {
			return 1
		}
		ms, _ := strconv.Atoi(os.Args[2])
		time.Sleep(time.Duration(ms) * time.Millisecond)
		return 0
	}

	if ms, err := strconv.Atoi(os.Getenv("FAKE_HELPER_CHILD_SLEEP_MS")); err == nil && ms > 0 {
		// As pass leaves gpg: a child that outlives the helper.
		self, _ := os.Executable()
		fork(self, ms)
	}

	if ms, err := strconv.Atoi(os.Getenv("FAKE_HELPER_SLEEP_MS")); err == nil && ms > 0 {
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	var rest strings.Builder
	for scanner.Scan() {
		rest.WriteString(scanner.Text())
		rest.WriteString("\n")
	}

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
		return save(root, name, creds)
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
		code := 0
		if os.Getenv("FAKE_HELPER_GET_DIE_AFTER") != "" {
			code = 1
		}
		writeJSON(struct {
			ServerURL string `json:"ServerURL"`
			Username  string `json:"Username"`
			Secret    string `json:"Secret"`
		}{url, e.Username, e.Secret})
		return code
	case "erase":
		url := strings.TrimSpace(rest.String())
		if slices.Contains(strings.Fields(os.Getenv("FAKE_HELPER_ERASE_FAIL")), url) {
			fmt.Println("simulated failure")
			return 1
		}
		if _, ok := creds[url]; !ok && os.Getenv("FAKE_HELPER_ERASE_MISSING") != "" {
			fmt.Printf("Error: %s is not in the password store.\n", url)
			return 1
		}
		delete(creds, url)
		return save(root, name, creds)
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

// fork starts a child that keeps this helper's stdout open for ms milliseconds.
func fork(self string, ms int) {
	child := exec.Command(self)
	child.Args = append(child.Args, "sleep", strconv.Itoa(ms))
	child.Stdout = os.Stdout
	_ = child.Start()
}

func save(root *os.Root, name string, creds map[string]entry) int {
	data, err := json.Marshal(creds)
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal state: %v\n", err)
		return 1
	}
	if err := root.WriteFile(name, data, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write state: %v\n", err)
		return 1
	}
	return 0
}
