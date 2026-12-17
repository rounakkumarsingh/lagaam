package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

// blockingServer returns a Server whose upstream blocks until release is closed (or the
// request is canceled), plus a harness that signs requests for base.
func blockingServer(t *testing.T, shutdown time.Duration) (*Server, chan struct{}, chan struct{}, chan error) {
	t.Helper()
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	upstreamErr := make(chan error, 1)
	s, err := New(Config{
		PlaceholderKeyID:  placeholderKey,
		PlaceholderSecret: placeholderSecret,
		Credentials:       staticCreds{creds: aws.Credentials{AccessKeyID: roleKey, SecretAccessKey: roleSecret}},
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		ShutdownTimeout:   shutdown,
		Transport: rtFunc(func(r *http.Request) (*http.Response, error) {
			started <- struct{}{}
			select {
			case <-release:
				return reply(200, "done"), nil
			case <-r.Context().Done():
				upstreamErr <- r.Context().Err()
				return nil, r.Context().Err()
			}
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	return s, started, release, upstreamErr
}

func TestServeGracefulShutdown(t *testing.T) {
	t.Parallel()
	s, started, release, _ := blockingServer(t, 5*time.Second)
	ln, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- s.Serve(ctx, ln) }()

	h := &harness{srv: &httptest.Server{URL: "http://" + ln.Addr().String()}}
	type result struct {
		status int
		body   string
		err    error
	}
	got := make(chan result, 1)
	req := h.signed(t, listTables)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			got <- result{err: err}
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		got <- result{status: resp.StatusCode, body: string(b)}
	}()
	<-started

	cancel() // begin shutdown with the request still in flight
	select {
	case err := <-served:
		t.Fatalf("Serve returned (%v) while a request was still in flight", err)
	case <-time.After(200 * time.Millisecond):
	}
	if conn, err := net.DialTimeout("tcp", ln.Addr().String(), 500*time.Millisecond); err == nil {
		conn.Close()
		t.Error("listener still accepts connections during shutdown")
	}

	close(release)
	select {
	case r := <-got:
		if r.err != nil || r.status != 200 || r.body != "done" {
			t.Errorf("in-flight request = %+v, want 200 done", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight request never completed")
	}
	select {
	case err := <-served:
		if err != nil {
			t.Errorf("Serve() = %v, want nil after a clean shutdown", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after the last request finished")
	}
}

func TestServeShutdownTimeoutClosesStuckRequests(t *testing.T) {
	t.Parallel()
	s, started, _, upstreamErr := blockingServer(t, 100*time.Millisecond)
	ln, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- s.Serve(ctx, ln) }()

	h := &harness{srv: &httptest.Server{URL: "http://" + ln.Addr().String()}}
	req := h.signed(t, listTables)
	go func() { _, _ = http.DefaultClient.Do(req) }()
	<-started

	cancel()
	select {
	case err := <-served:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Serve() = %v, want an error wrapping context.DeadlineExceeded", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not give up on the stuck request")
	}
	select {
	case err := <-upstreamErr:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("upstream saw %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("the stuck upstream call was not canceled")
	}
}

func TestServeRefusesNonLoopback(t *testing.T) {
	t.Parallel()
	s, _, _, _ := blockingServer(t, time.Second)
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Skipf("cannot listen on 0.0.0.0: %v", err)
	}
	defer ln.Close()
	if err := s.Serve(context.Background(), ln); err == nil {
		t.Error("Serve accepted a listener that is reachable from the network")
	}
}

func TestListenIsLoopbackWithRealPort(t *testing.T) {
	t.Parallel()
	ln, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := ln.Addr().(*net.TCPAddr)
	if !addr.IP.IsLoopback() || addr.Port == 0 {
		t.Errorf("Listen() bound %s, want loopback with a real port", addr)
	}
}
