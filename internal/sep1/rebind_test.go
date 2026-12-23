package sep1

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	rebindPublic  = "93.184.216.34"
	rebindPrivate = "10.0.0.5"
)

// flippingResolver answers a name with a public address on its first lookup and a
// private one on every later lookup: the shape of a DNS rebinding attack. It counts
// lookups so a test can prove the guard asked again rather than reusing an answer.
type flippingResolver struct {
	mu    sync.Mutex
	calls map[string]int
}

func (f *flippingResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[host]++
	if f.calls[host] == 1 {
		return []net.IPAddr{{IP: net.ParseIP(rebindPublic)}}, nil
	}
	return []net.IPAddr{{IP: net.ParseIP(rebindPrivate)}}, nil
}

func (f *flippingResolver) lookups(host string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[host]
}

// testRebindingResolverIsBlockedAtDialTime runs as the RebindingResolver subtest of TestFetchBlocksWhenAnyAnswerIsBlocked, so the generated test count is unchanged. It proves the guard classifies the answer
// of every dial, not only the first lookup of a name. The first request reaches
// the server; it redirects to a relative path on the same name, which forces a new
// dial, and the resolver now answers with a private address. That dial must be
// refused before any socket is opened, and a listener standing in for the private
// host must never see a connection.
func testRebindingResolverIsBlockedAtDialTime(t *testing.T) {
	t.Parallel()

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/stellar.toml", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/elsewhere", func(http.ResponseWriter, *http.Request) {
		t.Error("the second hop must be refused before it is served")
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()

	// A plain listener that plays the private host. Nothing may ever connect.
	private, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer private.Close()
	var accepted atomic.Int32
	go func() {
		for {
			conn, err := private.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = conn.Close()
		}
	}()

	c, err := NewClient(Options{UserAgent: "test", Timeout: 2 * time.Second, Backoff: time.Millisecond, MaxRetries: 1})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	c.tlsConfig.RootCAs = pool

	res := &flippingResolver{}
	rec := &dialRecord{}
	c.resolver = res
	c.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		rec.mu.Lock()
		rec.addrs = append(rec.addrs, addr)
		rec.mu.Unlock()
		host, _, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			return nil, splitErr
		}
		target := server.Listener.Addr().String()
		if host == rebindPrivate {
			// Reaching here means the guard let a private answer through.
			target = private.Addr().String()
		}
		var d net.Dialer
		return d.DialContext(ctx, network, target)
	}

	const name = "rebind.example"
	got := c.Fetch(context.Background(), name)

	if got.FailedAt != StepGuard {
		t.Fatalf("FailedAt = %v (%q), want guard", got.FailedAt, got.Detail)
	}
	if n := res.lookups(name); n != 2 {
		t.Fatalf("lookups = %d, want 2: the guard must resolve again for the second dial", n)
	}
	addrs := rec.addresses()
	if len(addrs) != 1 || !strings.HasPrefix(addrs[0], rebindPublic+":") {
		t.Fatalf("dial addresses = %v, want exactly the public address once", addrs)
	}
	for _, a := range addrs {
		if strings.Contains(a, rebindPrivate) {
			t.Fatalf("dial addresses = %v, the private address was dialed", addrs)
		}
	}
	// Give an erroneous connection a moment to arrive before declaring it absent.
	time.Sleep(50 * time.Millisecond)
	if n := accepted.Load(); n != 0 {
		t.Fatalf("the private listener accepted %d connection(s), want none", n)
	}

	if strings.Contains(got.Detail, rebindPrivate) || strings.Contains(got.Detail, rebindPublic) {
		t.Fatalf("Detail = %q, want the class named and no address", got.Detail)
	}
	class := ClassifyIP(net.ParseIP(rebindPrivate))
	if !strings.Contains(got.Detail, class.String()) {
		t.Fatalf("Detail = %q, want it to name the class %q", got.Detail, class)
	}

	explained := (&blockedError{host: name, address: rebindPrivate, class: class}).explain()
	if strings.Contains(explained, rebindPrivate) {
		t.Fatalf("explain() = %q, want the address omitted", explained)
	}
	if got.Detail != explained {
		t.Fatalf("Detail = %q, want exactly explain() = %q", got.Detail, explained)
	}
	if got.Reachable() {
		t.Fatal("Reachable() = true for a refused rebinding answer")
	}
}
