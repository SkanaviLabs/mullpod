// Copyright (c) 2026 Stanislav Yurin, AI Security Engineering LLC dba Skanavi
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"
)

// netDialer is the network the router dials through: the tunnel (a plain
// net.Dialer in tests).
type netDialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// Dialer opens a TCP connection to a target through the exit chosen by a Selection.
type Dialer struct {
	cat     *Catalog
	picker  *Picker
	br      *Breaker
	net     netDialer
	timeout time.Duration
	ready   func() bool // nil = always; while false, dials wait instead of benching exits
}

// readyPoll is how often a waiting dial checks whether the tunnel is back.
const readyPoll = 50 * time.Millisecond

// awaitReady waits for the tunnel until deadline, so a dropped probe or a
// switch of entry server delays new connections instead of failing them.
func (d *Dialer) awaitReady(ctx context.Context, deadline time.Time) error {
	for d.ready != nil && !d.ready() {
		left := time.Until(deadline)
		if left <= 0 {
			return errTunnelDown
		}
		sleepCtx(ctx, min(left, readyPoll))
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return nil
}

// UpstreamError means the exit's SOCKS proxy itself could not be used.
type UpstreamError struct {
	Server string
	Err    error
}

func (e *UpstreamError) Error() string { return fmt.Sprintf("upstream %s: %v", e.Server, e.Err) }
func (e *UpstreamError) Unwrap() error { return e.Err }

// Dial returns the connection and the server it exits from. While the tunnel is
// down it waits up to the dial timeout for it to come back; a read-only check
// (Peek) fails at once instead.
func (d *Dialer) Dial(ctx context.Context, sel Selection, target string) (net.Conn, string, error) {
	wait := d.timeout
	if sel.Peek {
		wait = 0
	}
	if err := d.awaitReady(ctx, time.Now().Add(wait)); err != nil {
		return nil, "", err
	}
	if sel.Exit == exitCurrent {
		ctx, cancel := context.WithTimeout(ctx, d.timeout)
		defer cancel()
		c, err := d.net.DialContext(ctx, "tcp", target)
		return c, exitCurrent, err
	}
	host, ps, err := net.SplitHostPort(target)
	if err != nil {
		return nil, "", err
	}
	port, err := strconv.Atoi(ps)
	if err != nil || port <= 0 || port > 65535 {
		return nil, "", fmt.Errorf("bad port %q", ps)
	}

	tried := map[string]bool{}
	var last error
	waited := false
	for attempt := 0; attempt < 2; attempt++ {
		r, err := d.picker.Pick(sel, tried)
		if err != nil {
			if last != nil {
				return nil, "", last
			}
			return nil, "", err
		}
		tried[r.Hostname] = true
		c, err := d.viaRelay(ctx, r, host, port)
		if err == nil {
			d.br.OK(r.Hostname)
			if sel.Session != "" && !sel.Peek {
				c = &heldConn{Conn: c, release: d.picker.Hold(sel)}
			}
			return c, r.Hostname, nil
		}
		var te *TargetError
		if errors.As(err, &te) {
			d.br.OK(r.Hostname)
			return nil, r.Hostname, err
		}
		if ctx.Err() != nil {
			return nil, r.Hostname, ctx.Err()
		}
		if d.ready != nil && !d.ready() {
			// Not the exit's fault: once the tunnel is back, try again (only
			// once, so a flapping tunnel can't keep a client waiting).
			if waited {
				return nil, r.Hostname, errTunnelDown
			}
			waited = true
			if err := d.awaitReady(ctx, time.Now().Add(wait)); err != nil {
				return nil, r.Hostname, err
			}
			delete(tried, r.Hostname)
			attempt--
			continue
		}
		pen := d.br.Fail(r.Hostname)
		slog.Warn("upstream failed", "server", r.Hostname, "err", err.Error(), "benched_s", int(pen.Seconds()))
		last = &UpstreamError{Server: r.Hostname, Err: err}
	}
	return nil, "", last
}

func (d *Dialer) viaRelay(ctx context.Context, r *Relay, host string, port int) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	addr, err := d.cat.Resolve(ctx, r)
	if err != nil {
		return nil, err
	}
	// Reaching an exit's proxy inside the tunnel is fast; a slow TCP connect means it's dead.
	cctx, ccancel := context.WithTimeout(ctx, min(5*time.Second, d.timeout))
	c, err := d.net.DialContext(cctx, "tcp", addr)
	ccancel()
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	if err := socksConnect(c, host, port); err != nil {
		c.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	return c, nil
}

// heldConn keeps its session alive until the connection closes.
type heldConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *heldConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

// CloseWrite half-closes like the underlying connection, or closes it fully
// when that can't half-close (what splice does for a plain net.Conn).
func (c *heldConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Close()
}
