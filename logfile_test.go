// Copyright (c) 2026 Stanislav Yurin, AI Security Engineering LLC dba Skanavi
// SPDX-License-Identifier: MIT

package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeLines(t *testing.T, w io.Writer, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if _, err := io.WriteString(w, l+"\n"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLogRotation(t *testing.T) {
	var crash *os.File
	old := setCrashOutput
	setCrashOutput = func(f *os.File) error { crash = f; return nil }
	t.Cleanup(func() { setCrashOutput = old })

	path := filepath.Join(t.TempDir(), "m.log")
	// The size of a log left by an earlier run counts.
	os.WriteFile(path, []byte("line0\n"), 0o600)
	r, err := openRotating(path, 12, 2)
	if err != nil {
		t.Fatal(err)
	}
	// 6 bytes each, two per file: line0-1, 2-3, 4-5, 6; the first pair is dropped.
	writeLines(t, r, "line1", "line2", "line3", "line4", "line5", "line6")
	for p, want := range map[string]string{
		path: "line6\n", path + ".1": "line4\nline5\n", path + ".2": "line2\nline3\n",
	} {
		if got := string(mustRead(t, p)); got != want {
			t.Errorf("%s = %q, want %q", filepath.Base(p), got, want)
		}
	}
	if _, err := os.Stat(path + ".3"); !os.IsNotExist(err) {
		t.Errorf("more than keep files: %v", err)
	}
	if crash != r.f {
		t.Error("crash output does not follow the current file")
	}
	if err := r.Close(); err != nil || crash != nil {
		t.Errorf("close: %v, crash output %v", err, crash)
	}
}

func TestLogRotationOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m.log")
	r, err := openRotating(path, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	writeLines(t, r, "aaaa", "bbbb")
	if got := string(mustRead(t, path)); got != "aaaa\nbbbb\n" {
		t.Errorf("log = %q", got)
	}

	dev, err := openRotating(os.DevNull, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	if dev.max != 0 {
		t.Error("a device would be rotated")
	}
}

func TestLogRotationFailureKeepsLogging(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m.log")
	r, err := openRotating(path, 8, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	// A directory in the way makes the rename fail.
	if err := os.MkdirAll(filepath.Join(path+".1", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeLines(t, r, "line1", "line2")
	got := string(mustRead(t, path))
	if !strings.HasPrefix(got, "line1\n") || !strings.HasSuffix(got, "line2\n") || !strings.Contains(got, "log rotation failed") {
		t.Errorf("log = %q", got)
	}
}

func TestLogFlagsRejected(t *testing.T) {
	for _, args := range [][]string{{"-log-max-mb", "-1"}, {"-log-keep", "0"}} {
		if code := cli(args, io.Discard, io.Discard); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}
