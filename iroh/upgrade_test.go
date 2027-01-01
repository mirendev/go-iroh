package iroh

// A connection dialed knowing only the relay must reach a validated,
// SELECTED direct path shortly after the handshake — punch-on-ready, not the
// 60s upgrade tick. Selection is what carries the bytes.

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
)

func TestRelayToDirectUpgrade(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	srv := newEchoRelayServer(t)
	relayURL := srv.url(t)
	mode := relay.ModeCustom(relay.MapFromURLs(relayURL))
	const alpn = "upgrade-test/0"

	srvKey, _ := key.GenerateSecretKey()
	server, err := Bind(ctx,
		WithSecretKey(srvKey),
		WithALPNs(alpn),
		WithRelayMode(mode),
		WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(ctx)

	client, err := Bind(ctx,
		WithRelayMode(mode),
		WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Shutdown(ctx)

	if err := server.Online(ctx); err != nil {
		t.Fatalf("server online: %v", err)
	}
	if err := client.Online(ctx); err != nil {
		t.Fatalf("client online: %v", err)
	}

	go func() {
		conn, err := server.Accept(ctx)
		if err != nil {
			return
		}
		<-conn.Context().Done()
	}()

	// Relay-only address, as when the relay wins a candidate race: everything
	// direct must be learned over the connection itself.
	addr := netaddr.NewEndpointAddr(server.ID()).WithRelayURL(relayURL)
	conn, err := client.Connect(ctx, addr, alpn)
	if err != nil {
		t.Fatalf("relay connect: %v", err)
	}
	defer conn.CloseWithError(0, "")

	for _, p := range conn.Paths() {
		if !p.Relayed {
			t.Fatalf("premise broken: direct path present right after a relay-only dial: %+v", p)
		}
	}

	// ~5s locally (ADD_ADDRESS round trip + 5s heartbeat reselect); 30s is
	// CI headroom. First-punch-at-60s fails this bound.
	deadline := time.Now().Add(30 * time.Second)
	start := time.Now()
	for time.Now().Before(deadline) {
		for _, p := range conn.Paths() {
			if !p.Relayed && p.Selected && p.HasAddr && p.Validated {
				t.Logf("direct path selected after %v: %v", time.Since(start).Round(time.Second), p.Addr)
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	for _, p := range conn.Paths() {
		t.Logf("path: relayed=%v addr=%v validated=%v selected=%v", p.Relayed, p.Addr, p.Validated, p.Selected)
	}
	t.Fatal("relay-only connection never migrated to a selected direct path")
}

// A connection must upgrade promptly when either side learns its reachable
// address only after the first traversal round: a server that advertises an
// unreachable pinned address (a container IP) first, or a freshly bound
// client whose net report has not finished. The new candidate starts another
// round instead of waiting for the 60s upgrade tick.
func TestRelayToDirectUpgradeAfterLateCandidate(t *testing.T) {
	for _, late := range []string{"server", "client"} {
		t.Run(late, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()

			srv := newEchoRelayServer(t)
			relayURL := srv.url(t)
			mode := relay.ModeCustom(relay.MapFromURLs(relayURL))
			const alpn = "upgrade-test/0"
			// Bound to the unspecified address, an endpoint has no direct
			// candidate until one is pinned.
			bindAddr := func(side string) netip.AddrPort {
				if side == late {
					return netip.MustParseAddrPort("0.0.0.0:0")
				}
				return netip.MustParseAddrPort("127.0.0.1:0")
			}

			server, err := Bind(ctx, WithALPNs(alpn), WithRelayMode(mode), WithBindAddr(bindAddr("server")))
			if err != nil {
				t.Fatal(err)
			}
			defer server.Shutdown(ctx)
			client, err := Bind(ctx, WithRelayMode(mode), WithBindAddr(bindAddr("client")))
			if err != nil {
				t.Fatal(err)
			}
			defer client.Shutdown(ctx)
			lateEP := server
			if late == "client" {
				lateEP = client
			}
			port := lateEP.LocalAddr().Port()
			if late == "server" {
				server.AddExternalAddr(netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), port))
			}
			if err := server.Online(ctx); err != nil {
				t.Fatalf("server online: %v", err)
			}
			if err := client.Online(ctx); err != nil {
				t.Fatalf("client online: %v", err)
			}
			go func() {
				conn, err := server.Accept(ctx)
				if err != nil {
					return
				}
				<-conn.Context().Done()
			}()

			conn, err := client.Connect(ctx, netaddr.NewEndpointAddr(server.ID()).WithRelayURL(relayURL), alpn)
			if err != nil {
				t.Fatalf("relay connect: %v", err)
			}
			defer conn.CloseWithError(0, "")

			// Let the first round run without the reachable candidate, then
			// discover it, as a net report would.
			time.Sleep(2 * time.Second)
			lateEP.AddExternalAddr(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port))

			deadline := time.Now().Add(30 * time.Second)
			start := time.Now()
			for time.Now().Before(deadline) {
				for _, p := range conn.Paths() {
					if !p.Relayed && p.Selected && p.HasAddr && p.Validated {
						t.Logf("direct path selected %v after the reachable candidate: %v", time.Since(start).Round(time.Second), p.Addr)
						return
					}
				}
				time.Sleep(500 * time.Millisecond)
			}
			for _, p := range conn.Paths() {
				t.Logf("path: relayed=%v addr=%v validated=%v selected=%v", p.Relayed, p.Addr, p.Validated, p.Selected)
			}
			t.Fatal("never upgraded after the reachable candidate arrived")
		})
	}
}

// A second connection to a peer that is already direct over another
// connection must still punch its own way off the relay: the peer-wide
// selection says nothing about this connection's paths.
func TestRelayToDirectUpgradeSecondConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	srv := newEchoRelayServer(t)
	relayURL := srv.url(t)
	mode := relay.ModeCustom(relay.MapFromURLs(relayURL))
	const alpn = "upgrade-test/0"
	loopback := netip.MustParseAddrPort("127.0.0.1:0")
	server, err := Bind(ctx, WithALPNs(alpn), WithRelayMode(mode), WithBindAddr(loopback))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(ctx)
	client, err := Bind(ctx, WithRelayMode(mode), WithBindAddr(loopback))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Shutdown(ctx)
	if err := server.Online(ctx); err != nil {
		t.Fatalf("server online: %v", err)
	}
	if err := client.Online(ctx); err != nil {
		t.Fatalf("client online: %v", err)
	}
	go func() {
		for {
			conn, err := server.Accept(ctx)
			if err != nil {
				return
			}
			go func() { <-conn.Context().Done() }()
		}
	}()

	addr := netaddr.NewEndpointAddr(server.ID()).WithRelayURL(relayURL)
	direct := func(conn *Conn) bool {
		for _, p := range conn.Paths() {
			if !p.Relayed && p.HasAddr && p.Validated {
				return true
			}
		}
		return false
	}
	waitDirect := func(name string, conn *Conn) {
		t.Helper()
		start := time.Now()
		for deadline := start.Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
			if direct(conn) {
				t.Logf("%s direct after %v", name, time.Since(start).Round(100*time.Millisecond))
				return
			}
		}
		for _, p := range conn.Paths() {
			t.Logf("%s path: relayed=%v addr=%v validated=%v selected=%v", name, p.Relayed, p.Addr, p.Validated, p.Selected)
		}
		t.Fatalf("%s never got a direct path", name)
	}

	first, err := client.Connect(ctx, addr, alpn)
	if err != nil {
		t.Fatalf("first connect: %v", err)
	}
	defer first.CloseWithError(0, "")
	waitDirect("first", first)

	second, err := client.Connect(ctx, addr, alpn)
	if err != nil {
		t.Fatalf("second connect: %v", err)
	}
	defer second.CloseWithError(0, "")
	waitDirect("second", second)
}
