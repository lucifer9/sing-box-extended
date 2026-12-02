package xhttp

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/xray/signal/done"

	"golang.org/x/net/http2"
)

func TestDownloadBodyRead(t *testing.T) {
	for _, test := range []struct {
		name  string
		abort bool
	}{
		{"end of stream", false},
		{"reset stream", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			finish := make(chan struct{})
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, "x")
				w.(http.Flusher).Flush()
				select {
				case <-finish:
				case <-r.Context().Done():
					return
				}
				if test.abort {
					panic(http.ErrAbortHandler)
				}
			}))
			server.EnableHTTP2 = true
			server.StartTLS()
			defer server.Close()

			transport := &http2.Transport{TLSClientConfig: server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
			defer transport.CloseIdleConnections()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			body := &WaitReadCloser{wait: done.New()}
			body.Set(resp.Body)
			defer body.Close()
			var b [1]byte
			if n, err := body.Read(b[:]); n != 1 || b[0] != 'x' || err != nil {
				t.Fatalf("read payload: n=%d, data=%q, err=%v", n, b, err)
			}
			close(finish)
			n, err := body.Read(b[:])
			if n != 0 {
				t.Fatalf("terminal read returned %d bytes", n)
			}
			if !test.abort {
				if err != io.EOF {
					t.Fatalf("expected EOF, got %v", err)
				}
				return
			}
			opErr, ok := err.(*net.OpError)
			if !ok || opErr.Op != "read" {
				t.Fatalf("expected connection read error, got %T: %v", err, err)
			}
			var streamErr http2.StreamError
			if !errors.As(err, &streamErr) || streamErr.Code != http2.ErrCodeInternal {
				t.Fatalf("expected underlying HTTP/2 stream reset, got %v", err)
			}
		})
	}
}
