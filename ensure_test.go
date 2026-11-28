package main

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

// routeGetBridge and dhcpHome are from the MacBook at the Thunderbolt cable,
// 2026-11-27 (macOS 27), with the hardware address and the domain name
// replaced. The chaddr line carries colons of its own.
const routeGetBridge = `   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: bridge0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500         0
`

const dhcpHome = `op = BOOTREPLY
htype = 1
flags = 0x0
hlen = 6
hops = 0
xid = 0xbf665d51
secs = 0
ciaddr = 0.0.0.0
yiaddr = 192.168.1.138
siaddr = 192.168.1.1
giaddr = 0.0.0.0
chaddr = 02:00:00:00:00:01
sname =
file =
options:
Options count is 11
dhcp_message_type (uint8): ACK 0x5
server_identifier (ip): 192.168.1.1
lease_time (uint32): 0xa8c0
renewal_t1_time_value (uint32): 0x5460
rebinding_t2_time_value (uint32): 0x93a8
subnet_mask (ip): 255.255.255.0
broadcast_address (ip): 192.168.1.255
router (ip_mult): {192.168.1.1}
domain_name (string): example.ts.net
domain_name_server (ip_mult): {192.168.1.210}
end (none):
`

// Constructed: a Tailscale exit node, the default route has an interface but
// no gateway.
const routeGetTunnel = `   route to: default
destination: default
       mask: default
  interface: utun4
      flags: <UP,DONE,STATIC,PRCLONING,GLOBAL>
`

// Constructed: a hotel router on the same addresses. The gateway matches, the
// DNS does not.
const dhcpForeign = `op = BOOTREPLY
yiaddr = 192.168.1.57
options:
router (ip_mult): {192.168.1.1}
domain_name_server (ip_mult): {192.168.1.1, 8.8.8.8}
`

func TestParseRouteGet(t *testing.T) {
	if iface, gw := parseRouteGet(routeGetBridge); iface != "bridge0" || gw != "192.168.1.1" {
		t.Errorf("bridge: got %q %q", iface, gw)
	}
	if iface, gw := parseRouteGet(routeGetTunnel); iface != "utun4" || gw != "" {
		t.Errorf("tunnel: got %q %q", iface, gw)
	}
}

func TestParseDHCP(t *testing.T) {
	routers, dns := parseDHCP(dhcpForeign)
	if !reflect.DeepEqual(routers, []string{"192.168.1.1"}) {
		t.Errorf("routers = %v", routers)
	}
	if !reflect.DeepEqual(dns, []string{"192.168.1.1", "8.8.8.8"}) {
		t.Errorf("dns = %v", dns)
	}
}

func TestDecideEnsure(t *testing.T) {
	cases := []struct {
		home, running bool
		want          ensureAction
	}{
		{true, true, ensureKeep},
		{true, false, ensureStart},
		{false, true, ensureStop},
		{false, false, ensureStayOff},
	}
	for _, c := range cases {
		if got := decideEnsure(c.home, c.running); got != c.want {
			t.Errorf("home=%v running=%v: got %v, want %v", c.home, c.running, got, c.want)
		}
	}
}

func TestOnHomeNetwork(t *testing.T) {
	home := HomeNetwork{Router: "192.168.1.1", DNS: "192.168.1.210"}
	cases := []struct {
		name     string
		route    string
		routeErr error
		packet   string
		want     bool
		reason   string // part of the explanation
	}{
		{"home over thunderbolt", routeGetBridge, nil, dhcpHome, true, "bridge0"},
		{"foreign network, same router address", routeGetBridge, nil, dhcpForeign, false, "8.8.8.8"},
		{"exit node", routeGetTunnel, nil, "", false, "gateway none"},
		{"offline", "", errors.New("no default route"), "", false, "no default route"},
		{"no lease", routeGetBridge, nil, "", false, "no DHCP lease"},
	}

	origRoute, origPacket := defaultRoute, dhcpPacket
	defer func() { defaultRoute, dhcpPacket = origRoute, origPacket }()

	for _, c := range cases {
		c := c
		defaultRoute = func() (string, string, error) {
			if c.routeErr != nil {
				return "", "", c.routeErr
			}
			iface, gw := parseRouteGet(c.route)
			return iface, gw, nil
		}
		dhcpPacket = func(iface string) (string, error) {
			if c.packet == "" {
				return "", errors.New("no DHCP lease on " + iface)
			}
			return c.packet, nil
		}
		got, why := onHomeNetwork(home)
		if got != c.want {
			t.Errorf("%s: got %v (%s), want %v", c.name, got, why, c.want)
		}
		if !strings.Contains(why, c.reason) {
			t.Errorf("%s: explanation %q lacks %q", c.name, why, c.reason)
		}
	}
}
