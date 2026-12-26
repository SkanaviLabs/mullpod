// Copyright (c) 2026 Stanislav Yurin, AI Security Engineering LLC dba Skanavi
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestDialCurrentAndBadTargets(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			c.Close()
		}
	}()

	d := &Dialer{net: &net.Dialer{Timeout: time.Second}, timeout: time.Second}
	c, server, err := d.Dial(context.Background(), Selection{Exit: exitCurrent}, ln.Addr().String())
	if err != nil || server != exitCurrent {
		t.Fatalf("current: %v %v", server, err)
	}
	c.Close()

	if _, _, err := d.Dial(context.Background(), Selection{Exit: "de"}, "noport"); err == nil {
		t.Error("target without port accepted")
	}
	if _, _, err := d.Dial(context.Background(), Selection{Exit: "de"}, "host:abc"); err == nil {
		t.Error("bad port accepted")
	}
}

func TestDialErrors(t *testing.T) {
	ctx := context.Background()
	br := NewBreaker(time.Second, time.Minute)

	// One dead exit: the second attempt has nothing left, so the first error wins.
	one := NewCatalog(nil)
	one.Set([]*Relay{{Hostname: "de-fra-wg-001", CountryCode: "de", CityCode: "fra", Active: true, Addr: "127.0.0.1:1"}})
	d := &Dialer{cat: one, picker: NewPicker(one, br, nil, time.Minute, 10), br: br,
		net: &net.Dialer{Timeout: 200 * time.Millisecond}, timeout: 200 * time.Millisecond}
	if _, _, err := d.Dial(ctx, Selection{Exit: "de"}, "127.0.0.1:9"); err == nil {
		t.Error("dead exit accepted")
	}

	// Two dead exits: both attempts fail, the last error is returned.
	two := NewCatalog(nil)
	two.Set([]*Relay{
		{Hostname: "de-fra-wg-001", CountryCode: "de", CityCode: "fra", Active: true, Addr: "127.0.0.1:1"},
		{Hostname: "de-fra-wg-002", CountryCode: "de", CityCode: "fra", Active: true, Addr: "127.0.0.1:1"},
	})
	d = &Dialer{cat: two, picker: NewPicker(two, NewBreaker(time.Second, time.Minute), nil, time.Minute, 10),
		br: NewBreaker(time.Second, time.Minute), net: &net.Dialer{Timeout: 200 * time.Millisecond}, timeout: 200 * time.Millisecond}
	if _, _, err := d.Dial(ctx, Selection{Exit: "de"}, "127.0.0.1:9"); err == nil {
		t.Error("two dead exits accepted")
	}

	// Cancel while dialing: the error is the context's, not the exit's.
	cctx, cancel := context.WithCancel(ctx)
	go func() { time.Sleep(10 * time.Millisecond); cancel() }()
	d = &Dialer{cat: two, picker: NewPicker(two, NewBreaker(time.Second, time.Minute), nil, time.Minute, 10),
		br: NewBreaker(time.Second, time.Minute), timeout: 2 * time.Second,
		net: dialFunc(func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})}
	if _, _, err := d.Dial(cctx, Selection{Exit: "de"}, "127.0.0.1:9"); !errors.Is(err, context.Canceled) {
		t.Errorf("cancel: %v", err)
	}

	// The tunnel goes down between the ready check and the failed dial.
	var calls atomic.Int32
	d = &Dialer{cat: two, picker: NewPicker(two, NewBreaker(time.Second, time.Minute), nil, time.Minute, 10),
		br: NewBreaker(time.Second, time.Minute), net: &net.Dialer{Timeout: 200 * time.Millisecond}, timeout: 200 * time.Millisecond,
		ready: func() bool { return calls.Add(1) == 1 }}
	if _, _, err := d.Dial(ctx, Selection{Exit: "de"}, "127.0.0.1:9"); !errors.Is(err, errTunnelDown) {
		t.Errorf("tunnel down after failure: %v", err)
	}
}

// A short tunnel outage delays a dial instead of failing it, and benches nobody.
func TestDialWaitsForTunnel(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, "se-sto-wg-001")
	r.d.timeout = 3 * time.Second
	target := silentServer(t, "")
	sel := Selection{Exit: "se", Session: "s"}
	var up atomic.Bool
	r.d.ready = up.Load
	recoverSoon := func() { time.Sleep(60 * time.Millisecond); up.Store(true) }

	// Down when the dial starts.
	go recoverSoon()
	c, _, err := r.d.Dial(ctx, sel, target)
	if err != nil {
		t.Fatalf("dial across an outage: %v", err)
	}
	c.Close()

	// Goes down while dialing the exit: the same exit is tried again.
	real := r.d.net
	var dials atomic.Int32
	r.d.net = dialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) == 1 {
			up.Store(false)
			go recoverSoon()
			return nil, errors.New("tunnel lost")
		}
		return real.DialContext(ctx, network, addr)
	})
	c, _, err = r.d.Dial(ctx, sel, target)
	if err != nil {
		t.Fatalf("dial interrupted by an outage: %v", err)
	}
	c.Close()
	if r.d.br.Unhealthy() != 0 {
		t.Error("tunnel outage benched the exit")
	}

	// Goes down on every attempt: give up instead of retrying forever.
	r.d.net = dialFunc(func(context.Context, string, string) (net.Conn, error) {
		up.Store(false)
		go recoverSoon()
		return nil, errors.New("tunnel lost")
	})
	if _, _, err := r.d.Dial(ctx, sel, target); !errors.Is(err, errTunnelDown) {
		t.Errorf("flapping tunnel: %v", err)
	}
	time.Sleep(100 * time.Millisecond) // let the last recoverSoon finish

	// Read-only checks don't wait; a canceled client stops waiting.
	up.Store(false)
	start := time.Now()
	if _, _, err := r.d.Dial(ctx, Selection{Exit: "se", Peek: true}, target); !errors.Is(err, errTunnelDown) {
		t.Errorf("peek: %v", err)
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if _, _, err := r.d.Dial(cctx, sel, target); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("canceled wait: %v", err)
	}
	if time.Since(start) > time.Second {
		t.Error("peek or canceled dial waited for the tunnel")
	}
}

func TestViaRelayResolveError(t *testing.T) {
	cat := NewCatalog(func(context.Context, string) ([]string, error) { return nil, errors.New("dns") })
	relay := &Relay{Hostname: "de-fra-wg-001", SocksName: "unresolvable"}
	d := &Dialer{cat: cat, net: &net.Dialer{}, timeout: time.Second}
	if _, err := d.viaRelay(context.Background(), relay, "example.com", 80); err == nil {
		t.Error("resolve error ignored")
	}
}

// ---- socks5 helpers ----

// heldConn releases its session once, however it is closed, and half-closes
// when the underlying connection can.
func TestHeldConnRelease(t *testing.T) {
	n := 0
	a, b := net.Pipe() // net.Pipe can't half-close: CloseWrite closes fully
	defer b.Close()
	c := &heldConn{Conn: a, release: func() { n++ }}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	c.Close()
	if n != 1 {
		t.Errorf("released %d times", n)
	}
	// A session forgotten (or never recorded) has nothing to hold.
	r := newRig(t, "se-sto-wg-001")
	r.picker.Hold(Selection{Exit: "se", Session: "gone"})()
}
