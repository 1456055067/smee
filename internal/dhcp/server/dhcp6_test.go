package server

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/tinkerbell/smee/internal/dhcp/data"
	"golang.org/x/net/ipv6"
)

// recordingV6 is a minimal HandleV6 implementation: stash whatever
// arrives so the test can assert on it. We don't reply — the spike's
// scope is "the listener wakes up, parses, and dispatches".
type recordingV6 struct {
	mu  sync.Mutex
	got []data.PacketV6
}

func (r *recordingV6) HandleV6(_ context.Context, _ *ipv6.PacketConn, p data.PacketV6) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, p)
}

func (r *recordingV6) packets() []data.PacketV6 {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]data.PacketV6, len(r.got))
	copy(out, r.got)
	return out
}

// TestServeV6_ReceivesSolicit binds the v6 listener on a high port on
// ::1 (no root needed, no multicast — we explicitly stay away from the
// well-known 547 path so the multicast-join branch in NewServerV6 stays
// dormant) and sends a hand-crafted Solicit to it. We assert the
// handler is invoked with the parsed message.
//
// Scope note: this is the spike's correctness check — it validates the
// read loop, the dhcpv6.FromBytes step, and the HandlerV6 dispatch. The
// reply path lands when reservation.HandlerV6 is added in a follow-up
// commit.
func TestServeV6_ReceivesSolicit(t *testing.T) {
	// Some CI runners disable IPv6 loopback. Skip cleanly there rather
	// than failing — the unit test isn't trying to gate v6 support on
	// the host kernel, just on our code.
	if _, err := net.ListenPacket("udp6", "[::1]:0"); err != nil {
		t.Skipf("no v6 loopback on this host: %v", err)
	}

	addr := &net.UDPAddr{IP: net.IPv6loopback, Port: 0} // OS-assigned ephemeral
	rec := &recordingV6{}
	srv, err := NewServerV6("", addr, rec)
	if err != nil {
		t.Fatalf("NewServerV6: %v", err)
	}
	// NewServerV6 opens a real conn; the test owns shutting it down via
	// context cancel + the goroutine's Close on ctx.Done.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	serverAddr := srv.Conn.LocalAddr().(*net.UDPAddr)
	go func() {
		_ = srv.Serve(ctx)
	}()

	// Build a Solicit. NewSolicit needs a MAC for the DUID-LLT; any
	// fabricated MAC is fine for the listener correctness check.
	mac, _ := net.ParseMAC("02:00:00:00:00:01")
	solicit, err := dhcpv6.NewSolicit(mac)
	if err != nil {
		t.Fatalf("NewSolicit: %v", err)
	}

	// Dial a fresh client socket and unicast to the listener. We don't
	// use the multicast group here — listener-correctness only.
	client, err := net.DialUDP("udp6", nil, serverAddr)
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	defer client.Close()
	if _, err := client.Write(solicit.ToBytes()); err != nil {
		t.Fatalf("client write: %v", err)
	}

	// Poll briefly for the handler to fire. Avoids a flaky fixed sleep
	// without complicating the production code with channels.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if pkts := rec.packets(); len(pkts) > 0 {
			got := pkts[0]
			msg, ok := got.Pkt.(*dhcpv6.Message)
			if !ok {
				t.Fatalf("expected *dhcpv6.Message, got %T", got.Pkt)
			}
			if msg.MessageType != dhcpv6.MessageTypeSolicit {
				t.Fatalf("expected Solicit, got %v", msg.MessageType)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("handler was not invoked within 2s")
}
