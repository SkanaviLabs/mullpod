// Copyright (c) 2026 Stanislav Yurin, AI Security Engineering LLC dba Skanavi
// SPDX-License-Identifier: MIT

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"sync"
)

// rotatingFile is the -log file. Before a write would take it past max bytes it
// is renamed to <path>.1 (older ones move to .2, .3, …, up to keep) and a new
// file is started. Crash output always goes to the current file.
type rotatingFile struct {
	path string
	max  int64 // 0 = never rotate
	keep int

	mu   sync.Mutex
	f    *os.File
	size int64
}

func openRotating(path string, max int64, keep int) (*rotatingFile, error) {
	r := &rotatingFile{path: path, max: max, keep: keep}
	if err := r.open(); err != nil {
		return nil, err
	}
	return r, nil
}

// open makes path the current file, closing the previous one. On failure the
// previous file stays in use.
func (r *rotatingFile) open() error {
	f, err := os.OpenFile(r.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err == nil {
		err = setCrashOutput(f)
	}
	if err != nil {
		f.Close()
		return err
	}
	if !st.Mode().IsRegular() {
		r.max = 0 // a device or a named pipe can't be rotated
	}
	if r.f != nil {
		r.f.Close()
	}
	r.f, r.size = f, st.Size()
	return nil
}

func (r *rotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.max > 0 && r.size > 0 && r.size+int64(len(p)) > r.max {
		if err := r.rotate(); err != nil {
			// Keep logging to the old file, and try again after another max
			// bytes rather than on every line. slog.Default would deadlock:
			// it is what is calling Write.
			r.size = 0
			slog.New(slog.NewJSONHandler(r.f, nil)).Warn("log rotation failed", "err", err.Error())
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	return n, err
}

func (r *rotatingFile) rotate() error {
	for i := r.keep; i > 0; i-- {
		from := r.path
		if i > 1 {
			from = fmt.Sprintf("%s.%d", r.path, i-1)
		}
		// A missing file just leaves a gap in the numbering.
		if err := os.Rename(from, fmt.Sprintf("%s.%d", r.path, i)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return r.open()
}

func (r *rotatingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	setCrashOutput(nil)
	return r.f.Close()
}
