package reservation

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"testing"

	"github.com/go-logr/logr"
	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
	"github.com/tinkerbell/smee/internal/dhcp/data"
)

// fakeBackendV6 returns a fixed (DHCP, Netboot) pair for any MAC,
// optionally tagged Disabled. NotFound errors can be opted into per
// MAC via the missing set so we can exercise the "no reservation"
// path without spinning up a real CR-based backend.
type fakeBackendV6 struct {
	disabled bool
	missing  map[string]bool
}

func (f *fakeBackendV6) GetByMac(_ context.Context, mac net.HardwareAddr) (*data.DHCP, *data.Netboot, error) {
	if f.missing[mac.String()] {
		return nil, nil, notFoundErr{}
	}
	return &data.DHCP{
		MACAddress: mac,
		IPAddress:  netip.MustParseAddr("203.0.113.10"),
		Disabled:   f.disabled,
	}, &data.Netboot{AllowNetboot: true}, nil
}

func (f *fakeBackendV6) GetByIP(_ context.Context, _ net.IP) (*data.DHCP, *data.Netboot, error) {
	return nil, nil, notFoundErr{}
}

type notFoundErr struct{}

func (notFoundErr) Error() string  { return "not found" }
func (notFoundErr) NotFound() bool { return true }

// runSolicitRoundTrip wires up a real UDPv6 socket pair, registers
// reservation.Handler.HandleV6 as the listener handler, sends `solicit`
// from a client socket, and returns the parsed Advertise (or an error
// if no reply arrived inside 2s).
//
// We keep it heavyweight (real sockets) rather than stub a fake
// PacketConn because the v4 test suite uses the same pattern — staying
// consistent makes upstream review easier and exercises the actual
// WriteTo path on `*ipv6.PacketConn` instead of an interface mock.
func runSolicitRoundTrip(t *testing.T, h *Handler, solicit *dhcpv6.Message) (*dhcpv6.Message, error) {
	t.Helper()
	// Skip when the host has no v6 loopback; the unit test isn't
	// trying to gate v6 support on the kernel, just on our code.
	if _, err := net.ListenPacket("udp6", "[::1]:0"); err != nil {
		t.Skipf("no v6 loopback on this host: %v", err)
	}

	// Server side: we don't use NewServerV6 here. Plain ListenUDP is
	// enough because we only need a socket the handler can WriteTo —
	// the production-side multicast-join logic is orthogonal to this
	// test's assertions.
	srvConn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Fatalf("server listen: %v", err)
	}
	defer srvConn.Close()
	srvAddr := srvConn.LocalAddr().(*net.UDPAddr)

	// Client side: unicast to the server addr; the server reads with
	// its own socket and replies via the handler's WriteTo.
	cliConn, err := net.DialUDP("udp6", nil, srvAddr)
	if err != nil {
		t.Fatalf("client dial: %v", err)
	}
	defer cliConn.Close()
	if _, err := cliConn.Write(solicit.ToBytes()); err != nil {
		t.Fatalf("client write: %v", err)
	}

	// Read the Solicit on the server side, hand it to the reservation
	// handler. We don't go through the listener loop — we test the
	// handler alone, which is the unit under test in this commit.
	rbuf := make([]byte, 4096)
	if err := srvConn.SetReadDeadline(deadlineNow()); err != nil {
		t.Fatalf("set read deadline: %v", err)
	}
	n, peer, err := srvConn.ReadFromUDP(rbuf)
	if err != nil {
		return nil, err
	}
	pkt, err := dhcpv6.FromBytes(rbuf[:n])
	if err != nil {
		return nil, err
	}

	// HandleV6 needs an *ipv6.PacketConn. Wrap srvConn the same way
	// production does (NewServerV6 → ipv6.NewPacketConn(s.Conn)).
	h.HandleV6(context.Background(), wrapIPv6(srvConn), data.PacketV6{
		Peer: peer,
		Pkt:  pkt,
		Md:   &data.Metadata{},
	})

	// Read the Advertise on the client side.
	if err := cliConn.SetReadDeadline(deadlineNow()); err != nil {
		t.Fatalf("client set read deadline: %v", err)
	}
	n, err = cliConn.Read(rbuf)
	if err != nil {
		return nil, err
	}
	adv, err := dhcpv6.FromBytes(rbuf[:n])
	if err != nil {
		return nil, err
	}
	msg, ok := adv.(*dhcpv6.Message)
	if !ok {
		t.Fatalf("expected *dhcpv6.Message, got %T", adv)
	}
	return msg, nil
}

func TestHandleV6_SolicitProducesAdvertise(t *testing.T) {
	mac := mustMACR(t, "02:00:00:00:00:42")
	h := &Handler{
		Backend: &fakeBackendV6{},
		Log:     logr.Discard(),
	}

	solicit, err := dhcpv6.NewSolicit(mac,
		dhcpv6.WithClientID(&dhcpv6.DUIDLL{
			HWType:        iana.HWTypeEthernet,
			LinkLayerAddr: mac,
		}),
		dhcpv6.WithArchType(iana.EFI_X86_64_HTTP),
	)
	if err != nil {
		t.Fatalf("NewSolicit: %v", err)
	}

	adv, err := runSolicitRoundTrip(t, h, solicit)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if adv.MessageType != dhcpv6.MessageTypeAdvertise {
		t.Fatalf("expected Advertise, got %s", adv.MessageType)
	}
	if adv.TransactionID != solicit.TransactionID {
		t.Errorf("xid mismatch: got %v want %v", adv.TransactionID, solicit.TransactionID)
	}
	if cid := adv.Options.ClientID(); cid == nil {
		t.Error("Advertise missing Client ID")
	}
	if sid := adv.Options.ServerID(); sid == nil {
		t.Error("Advertise missing Server ID")
	}
}

func TestHandleV6_NoMACBearingDUID_DropsSilently(t *testing.T) {
	// DUID-UUID has no link-layer address — handler should drop, not
	// crash, and not send a reply.
	mac := mustMACR(t, "02:00:00:00:00:43")
	h := &Handler{
		Backend: &fakeBackendV6{},
		Log:     logr.Discard(),
	}
	solicit, err := dhcpv6.NewSolicit(mac,
		dhcpv6.WithClientID(&dhcpv6.DUIDUUID{UUID: [16]byte{1, 2, 3, 4}}),
		dhcpv6.WithArchType(iana.EFI_X86_64_HTTP),
	)
	if err != nil {
		t.Fatalf("NewSolicit: %v", err)
	}
	if _, err := runSolicitRoundTrip(t, h, solicit); err == nil {
		t.Fatal("expected timeout / no-reply; got a reply")
	}
}

// buildRequest crafts a DHCPv6 Request directly (skipping the Solicit/
// Advertise round-trip) so a unit test can target Request→Reply in
// isolation. Real clients always discover us via Solicit first; the
// full chained flow gets its own integration test once Hook OS
// brings up a v6 client harness.
func buildRequest(t *testing.T, mac net.HardwareAddr) *dhcpv6.Message {
	t.Helper()
	m, err := dhcpv6.NewMessage()
	if err != nil {
		t.Fatalf("NewMessage: %v", err)
	}
	m.MessageType = dhcpv6.MessageTypeRequest
	m.AddOption(dhcpv6.OptClientID(&dhcpv6.DUIDLL{
		HWType:        iana.HWTypeEthernet,
		LinkLayerAddr: mac,
	}))
	m.AddOption(dhcpv6.OptServerID(&dhcpv6.DUIDLL{
		HWType:        iana.HWTypeEthernet,
		LinkLayerAddr: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	}))
	m.AddOption(dhcpv6.OptClientArchType(iana.EFI_X86_64_HTTP))
	return m
}

func TestHandleV6_RequestProducesReply(t *testing.T) {
	mac := mustMACR(t, "02:00:00:00:00:50")
	h := &Handler{
		Backend: &fakeBackendV6{},
		Log:     logr.Discard(),
	}
	req := buildRequest(t, mac)

	reply, err := runSolicitRoundTrip(t, h, req)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if reply.MessageType != dhcpv6.MessageTypeReply {
		t.Fatalf("expected Reply, got %s", reply.MessageType)
	}
	if reply.TransactionID != req.TransactionID {
		t.Errorf("xid mismatch: got %v want %v", reply.TransactionID, req.TransactionID)
	}
	if reply.Options.ClientID() == nil {
		t.Error("Reply missing Client ID")
	}
	if reply.Options.ServerID() == nil {
		t.Error("Reply missing Server ID")
	}
}

func TestHandleV6_Release_NoResponse(t *testing.T) {
	mac := mustMACR(t, "02:00:00:00:00:51")
	h := &Handler{
		Backend: &fakeBackendV6{},
		Log:     logr.Discard(),
	}
	rel, err := dhcpv6.NewMessage()
	if err != nil {
		t.Fatal(err)
	}
	rel.MessageType = dhcpv6.MessageTypeRelease
	rel.AddOption(dhcpv6.OptClientID(&dhcpv6.DUIDLL{
		HWType:        iana.HWTypeEthernet,
		LinkLayerAddr: mac,
	}))
	if _, err := runSolicitRoundTrip(t, h, rel); err == nil {
		t.Fatal("expected no reply to Release; got one")
	}
}

func TestHandleV6_AdvertiseHasBootURL_WhenNetbootEnabled(t *testing.T) {
	mac := mustMACR(t, "02:00:00:00:00:60")
	httpBase, _ := url.Parse("http://[fd00::1]:7171/ipxe")
	h := &Handler{
		Backend: &fakeBackendV6{},
		Log:     logr.Discard(),
		Netboot: Netboot{
			Enabled:           true,
			IPXEBinServerHTTP: httpBase,
		},
	}
	// Build a Solicit that passes IsNetbootClientV6: HTTPClient vendor
	// class + Option 61 arch.
	solicit, err := dhcpv6.NewSolicit(mac,
		dhcpv6.WithClientID(&dhcpv6.DUIDLL{
			HWType:        iana.HWTypeEthernet,
			LinkLayerAddr: mac,
		}),
		dhcpv6.WithOption(&dhcpv6.OptVendorClass{
			EnterpriseNumber: 343,
			Data:             [][]byte{[]byte("HTTPClient:Arch:00016")},
		}),
		dhcpv6.WithArchType(iana.EFI_X86_64_HTTP),
	)
	if err != nil {
		t.Fatal(err)
	}

	adv, err := runSolicitRoundTrip(t, h, solicit)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	got := adv.Options.BootFileURL()
	want := "http://[fd00::1]:7171/ipxe/02:00:00:00:00:60/ipxe.efi"
	if got != want {
		t.Errorf("BootFileURL: got %q want %q", got, want)
	}
}

func TestHandleV6_AdvertiseLacksBootURL_WhenNetbootDisabled(t *testing.T) {
	// Same client config as the previous test, but Netboot.Enabled=false.
	// Server should send Advertise without Option 59 so an operator
	// who hasn't yet configured the boot server doesn't accidentally
	// hand clients a stale URL.
	mac := mustMACR(t, "02:00:00:00:00:61")
	httpBase, _ := url.Parse("http://[fd00::1]:7171/ipxe")
	h := &Handler{
		Backend: &fakeBackendV6{},
		Log:     logr.Discard(),
		Netboot: Netboot{
			Enabled:           false,
			IPXEBinServerHTTP: httpBase,
		},
	}
	solicit, err := dhcpv6.NewSolicit(mac,
		dhcpv6.WithClientID(&dhcpv6.DUIDLL{
			HWType:        iana.HWTypeEthernet,
			LinkLayerAddr: mac,
		}),
		dhcpv6.WithOption(&dhcpv6.OptVendorClass{
			EnterpriseNumber: 343,
			Data:             [][]byte{[]byte("HTTPClient:Arch:00016")},
		}),
		dhcpv6.WithArchType(iana.EFI_X86_64_HTTP),
	)
	if err != nil {
		t.Fatal(err)
	}
	adv, err := runSolicitRoundTrip(t, h, solicit)
	if err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if got := adv.Options.BootFileURL(); got != "" {
		t.Errorf("expected no BootFileURL with Netboot disabled; got %q", got)
	}
}

func TestHandleV6_HardwareNotFound_DropsSilently(t *testing.T) {
	mac := mustMACR(t, "02:00:00:00:00:44")
	h := &Handler{
		Backend: &fakeBackendV6{missing: map[string]bool{mac.String(): true}},
		Log:     logr.Discard(),
	}
	solicit, err := dhcpv6.NewSolicit(mac,
		dhcpv6.WithClientID(&dhcpv6.DUIDLL{
			HWType:        iana.HWTypeEthernet,
			LinkLayerAddr: mac,
		}),
		dhcpv6.WithArchType(iana.EFI_X86_64_HTTP),
	)
	if err != nil {
		t.Fatalf("NewSolicit: %v", err)
	}
	if _, err := runSolicitRoundTrip(t, h, solicit); err == nil {
		t.Fatal("expected timeout / no-reply when hardware not found; got a reply")
	}
}
