package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"
)

// Listen binds a free port on the loopback interface only. The caller keeps the listener and
// hands it to Serve, so there is no window between choosing a port and using it.
func Listen() (net.Listener, error) {
	ln, err := new(net.ListenConfig).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("proxy: listen on loopback: %w", err)
	}
	return ln, nil
}

// Serve accepts requests on ln until ctx is canceled, then stops accepting and gives
// in-flight requests up to Config.ShutdownTimeout to finish before closing their
// connections. It returns nil after a clean shutdown.
//
// The proxy holds real credentials, so Serve refuses a listener that is not on loopback.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if addr, ok := ln.Addr().(*net.TCPAddr); !ok || !addr.IP.IsLoopback() {
		return fmt.Errorf("proxy: refusing to serve on non-loopback address %s", ln.Addr())
	}

	hs := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()

	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("proxy: serve: %w", err)
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.cfg.ShutdownTimeout)
	defer cancel()
	if err := hs.Shutdown(shutdownCtx); err != nil {
		_ = hs.Close() // cancels the contexts of requests still running
		<-errc         //nolint:errcheck // after Close it is http.ErrServerClosed
		return fmt.Errorf("proxy: shutdown: %w", err)
	}
	<-errc //nolint:errcheck // after Shutdown it is http.ErrServerClosed
	return nil
}
