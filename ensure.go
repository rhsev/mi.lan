package main

// ensure keeps milan running exactly while the machine is on its home network.
//
// It exists for a laptop. milan listens on every interface and admits whole
// address ranges (allowed_ips), and 192.168.1.* is also what many foreign
// routers hand out, in a hotel or at a friend's. A milan left running there
// would let any device on that network trigger scripts. So ensure starts milan
// at home and stops it everywhere else; a LaunchAgent calls it at login, on
// every network change and every few minutes (scripts/rhsev.milan-ensure.plist).
//
// The default gateway's address alone does not identify the home network, for
// the same reason. Its MAC address would, but macOS hides the ARP table from
// processes without the Local Network permission (an ssh session saw an empty
// table on 2026-11-27 while pings went through), so ensure reads the DHCP lease
// of the interface that carries the default route instead: at home the DHCP
// server announces the home router and a DNS server no foreign network
// announces. That needs DHCP on that interface; a machine with a static
// address is not what ensure is for.
//
// The identity check against Dylan still guards the start, as with `milan
// start`. It is not part of the home test: Dylan is reachable through
// Tailscale from anywhere, and an outage of Dylan at home is no reason to stop.

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// HomeNetwork is what the home DHCP server announces (config.yaml,
// milan.home_network).
type HomeNetwork struct {
	Router string `yaml:"router"` // default gateway, e.g. 192.168.1.1
	DNS    string `yaml:"dns"`    // a DNS server only the home network announces
}

// defaultRoute returns interface and gateway of the IPv4 default route; a var
// so tests can stand in.
var defaultRoute = func() (iface, gateway string, err error) {
	out, err := exec.Command("route", "-n", "get", "default").CombinedOutput()
	if err != nil {
		return "", "", fmt.Errorf("no default route")
	}
	iface, gateway = parseRouteGet(string(out))
	if iface == "" {
		return "", "", fmt.Errorf("no default route")
	}
	return iface, gateway, nil
}

// parseRouteGet reads `route -n get default`. A route through a tunnel (a
// Tailscale exit node) names an interface but no gateway.
func parseRouteGet(out string) (iface, gateway string) {
	for _, line := range strings.Split(out, "\n") {
		key, val, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "interface":
			iface = strings.TrimSpace(val)
		case "gateway":
			gateway = strings.TrimSpace(val)
		}
	}
	return iface, gateway
}

// dhcpPacket returns what macOS keeps of the DHCP lease on iface; a var so
// tests can stand in.
var dhcpPacket = func(iface string) (string, error) {
	out, err := exec.Command("ipconfig", "getpacket", iface).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("no DHCP lease on %s", iface)
	}
	return string(out), nil
}

// parseDHCP picks the router and DNS server lists out of `ipconfig getpacket`,
// where they read "router (ip_mult): {192.168.1.1}".
func parseDHCP(out string) (routers, dns []string) {
	for _, line := range strings.Split(out, "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(key)
		if len(fields) == 0 {
			continue
		}
		var list []string
		for _, v := range strings.Split(strings.Trim(strings.TrimSpace(val), "{}"), ",") {
			if v = strings.TrimSpace(v); v != "" {
				list = append(list, v)
			}
		}
		switch fields[0] {
		case "router":
			routers = list
		case "domain_name_server":
			dns = list
		}
	}
	return routers, dns
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// onHomeNetwork reports whether the default route leads into the home network,
// and in words why or why not.
func onHomeNetwork(h HomeNetwork) (bool, string) {
	iface, gw, err := defaultRoute()
	if err != nil {
		return false, err.Error()
	}
	if gw != h.Router {
		if gw == "" {
			gw = "none"
		}
		return false, fmt.Sprintf("default route via %s, gateway %s, home is %s", iface, gw, h.Router)
	}
	pkt, err := dhcpPacket(iface)
	if err != nil {
		return false, err.Error()
	}
	routers, dns := parseDHCP(pkt)
	if !contains(routers, h.Router) || !contains(dns, h.DNS) {
		return false, fmt.Sprintf("DHCP on %s announces router %s and DNS %s, home announces %s and %s",
			iface, strings.Join(routers, ","), strings.Join(dns, ","), h.Router, h.DNS)
	}
	return true, fmt.Sprintf("gateway %s via %s, DHCP DNS %s", gw, iface, h.DNS)
}

type ensureAction int

const (
	ensureKeep    ensureAction = iota // home, running
	ensureStart                       // home, not running
	ensureStop                        // away, running
	ensureStayOff                     // away, not running
)

func decideEnsure(home, running bool) ensureAction {
	switch {
	case home && running:
		return ensureKeep
	case home:
		return ensureStart
	case running:
		return ensureStop
	default:
		return ensureStayOff
	}
}

// interactive reports whether stdout is a terminal. Under the LaunchAgent the
// unchanged cases would add a line to the log every few minutes; only a change
// of state is worth one there.
func interactive() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func ensure() {
	if runtime.GOOS != "darwin" {
		fmt.Println("ensure is macOS only: it reads the default route and the DHCP lease with route and ipconfig")
		os.Exit(1)
	}
	// A machine whose milan runs under the rhsev.milan agent keeps it up
	// unconditionally (the mini). Starting and stopping beside launchd would
	// fight it, see managedByLaunchd.
	if launchdJobLoaded() {
		fmt.Printf("Milan runs under launchd (%s), which keeps it up regardless of the network; ensure is for machines without that agent\n", launchdTarget())
		os.Exit(1)
	}
	cfg, err := loadConfig()
	if err != nil {
		fmt.Println("Error:", err)
		os.Exit(1)
	}
	h := cfg.Milan.HomeNetwork
	if h.Router == "" || h.DNS == "" {
		fmt.Println("ensure needs milan.home_network.router and milan.home_network.dns in config.yaml")
		os.Exit(1)
	}

	home, why := onHomeNetwork(h)
	_, running := isRunning()
	stamp := time.Now().Format("2006-01-02 15:04:05")
	switch decideEnsure(home, running) {
	case ensureKeep:
		if interactive() {
			fmt.Printf("%s home network (%s), milan running\n", stamp, why)
		}
	case ensureStayOff:
		if interactive() {
			fmt.Printf("%s not on the home network (%s), milan stays off\n", stamp, why)
		}
	case ensureStart:
		fmt.Printf("%s home network (%s), starting milan\n", stamp, why)
		start(false)
	case ensureStop:
		fmt.Printf("%s not on the home network (%s), stopping milan\n", stamp, why)
		stop()
	}
}
