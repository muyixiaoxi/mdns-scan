package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/muyixiaoxi/mdns-scan/internal/aggregate"
	"github.com/muyixiaoxi/mdns-scan/internal/mdns"
	"github.com/muyixiaoxi/mdns-scan/internal/render"
)

func main() {
	cidrFlag := flag.String("cidr", "", "Target CIDR(s), comma-separated (e.g. 192.168.1.0/24,fd00::/64)")
	portsFlag := flag.String("ports", "1-65535", "Port range to filter, e.g. 1-65535 or 80,443,5000-6000")
	timeoutFlag := flag.Duration("timeout", 5*time.Second, "mDNS collection window duration")
	ifaceFlag := flag.String("iface", "", "Network interface to use (default: all multicast interfaces)")
	jsonFlag := flag.Bool("json", false, "Output in JSON format")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: mdns-scan [flags]\n\nScans the local network for mDNS/DNS-SD services and reports deep banner information.\n\nFlags:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n  mdns-scan -cidr 192.168.1.0/24 -ports 1-65535\n  mdns-scan -cidr 192.168.1.0/24 -ports 80,443,5000-6000 -timeout 10s -json\n  mdns-scan -cidr fd00::/64 -ports 1-65535 -iface en0\n")
	}
	flag.Parse()

	if *cidrFlag == "" {
		fmt.Fprintln(os.Stderr, "error: -cidr is required")
		flag.Usage()
		os.Exit(1)
	}

	// Parse CIDRs.
	var cidrs []*net.IPNet
	var targets []net.IP
	for _, c := range strings.Split(*cidrFlag, ",") {
		c = strings.TrimSpace(c)
		_, ipNet, err := net.ParseCIDR(c)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: invalid CIDR %q: %v\n", c, err)
			os.Exit(1)
		}
		cidrs = append(cidrs, ipNet)
		targets = append(targets, expandCIDR(ipNet)...)
	}

	// Parse port range.
	portMin, portMax, err := parsePorts(*portsFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: invalid ports %q: %v\n", *portsFlag, err)
		os.Exit(1)
	}

	// Run probe.
	client := mdns.NewClient(*timeoutFlag, *ifaceFlag)
	fmt.Fprintf(os.Stderr, "[*] Probing mDNS on %s (ports %d-%d, timeout %s)...\n", *cidrFlag, portMin, portMax, *timeoutFlag)

	records, err := client.Probe(context.Background(), targets)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	fmt.Fprintf(os.Stderr, "[*] Collected %d raw records, aggregating...\n", len(records))

	// Aggregate and filter.
	result := aggregate.Aggregate(records, cidrs, portMin, portMax)
	fmt.Fprintf(os.Stderr, "[*] Found %d services, %d PTR types\n", len(result.Services), len(result.PTRs))

	// Render.
	if *jsonFlag {
		if err := render.JSON(os.Stdout, result); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
	} else {
		render.Text(os.Stdout, result)
	}
}

// parsePorts parses a port specification like "1-65535" or "80,443,5000-6000"
// and returns the overall min and max. For simplicity the filter is a single
// contiguous range (min, max); comma-separated specs widen to the overall
// envelope.
func parsePorts(spec string) (uint16, uint16, error) {
	var globalMin, globalMax uint16
	globalMin = 65535
	globalMax = 0
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if strings.Contains(part, "-") {
			sides := strings.SplitN(part, "-", 2)
			lo, err := strconv.ParseUint(sides[0], 10, 16)
			if err != nil {
				return 0, 0, err
			}
			hi, err := strconv.ParseUint(sides[1], 10, 16)
			if err != nil {
				return 0, 0, err
			}
			if uint16(lo) < globalMin {
				globalMin = uint16(lo)
			}
			if uint16(hi) > globalMax {
				globalMax = uint16(hi)
			}
		} else {
			p, err := strconv.ParseUint(part, 10, 16)
			if err != nil {
				return 0, 0, err
			}
			if uint16(p) < globalMin {
				globalMin = uint16(p)
			}
			if uint16(p) > globalMax {
				globalMax = uint16(p)
			}
		}
	}
	return globalMin, globalMax, nil
}

// expandCIDR expands a CIDR into individual IPs for unicast fallback probing.
// For large CIDRs (>1024 hosts) only the first 1024 are returned to limit
// traffic.
func expandCIDR(ipNet *net.IPNet) []net.IP {
	const maxHosts = 1024
	var ips []net.IP
	ip := ipNet.IP.Mask(ipNet.Mask)
	for cur := cloneIP(ip); ipNet.Contains(cur); incIP(cur) {
		ips = append(ips, cloneIP(cur))
		if len(ips) >= maxHosts {
			break
		}
	}
	return ips
}

func cloneIP(ip net.IP) net.IP {
	dup := make(net.IP, len(ip))
	copy(dup, ip)
	return dup
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}
