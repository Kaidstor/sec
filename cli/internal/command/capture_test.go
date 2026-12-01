//go:build darwin || linux

package command

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCaptureFromClipboard(t *testing.T) {
	testStore(t)
	dir := t.TempDir()
	for _, bin := range []string{"pbpaste", "wl-paste"} {
		if err := os.WriteFile(filepath.Join(dir, bin), []byte("#!/bin/sh\nprintf '%s' \"$TEST_CLIPBOARD\"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, ".sec"), []byte("project: tmp\ndefault: prod\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))

	capture := func(value, ref string, updated bool, args ...string) {
		t.Helper()
		t.Setenv("TEST_CLIPBOARD", value)
		code, out := runCLI(t, append([]string{"capture", "--json"}, args...)...)
		if code != 0 || strings.Contains(out, value) {
			t.Fatalf("capture: exit=%d, stdout=%q", code, out)
		}
		envelope := decodeEnvelope(t, out)
		data, _ := envelope["data"].(map[string]any)
		if envelope["command"] != "capture" || data["ref"] != ref || data["updated"] != updated {
			t.Fatalf("capture: %s", out)
		}
	}

	capture("synthetic-clipboard-first", "tmp/val", false)
	capture("synthetic-clipboard-second", "tmp/val", true)
	capture("synthetic-clipboard-key", "tmp/TOKEN", false, "--path", "TOKEN")
	capture("synthetic-clipboard-profile", "demo@dev/TOKEN", false, "--path", "demo@dev/TOKEN")

	code, old := runCLI(t, "get", "tmp@/val", "--prev", "1")
	if code != 0 || old != "synthetic-clipboard-first\n" {
		t.Fatalf("capture history: exit=%d, stdout=%q", code, old)
	}
	if code, _ := runCLI(t, "capture", "--json", "--path", "/TOKEN"); code != 2 {
		t.Fatalf("invalid capture path: exit=%d", code)
	}
}
