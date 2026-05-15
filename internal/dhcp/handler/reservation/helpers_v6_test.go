package reservation

import (
	"net"
	"testing"
	"time"

	"golang.org/x/net/ipv6"
)

// Small test-only helpers split into their own file so the main
// handler_v6_test.go reads top-to-bottom as test cases.

func wrapIPv6(c *net.UDPConn) *ipv6.PacketConn { return ipv6.NewPacketConn(c) }

func mustMACR(t *testing.T, s string) net.HardwareAddr {
	t.Helper()
	mac, err := net.ParseMAC(s)
	if err != nil {
		t.Fatal(err)
	}
	return mac
}

// deadlineNow is a 2-second timeout in the future. Pulled out so each
// test isn't littered with `time.Now().Add(2 * time.Second)`.
func deadlineNow() time.Time { return time.Now().Add(2 * time.Second) }
