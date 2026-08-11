// Package mdns implements a minimal multicast-DNS (mDNS / DNS-SD) prober.
//
// It follows the standard Bonjour/DNS-SD discovery flow:
//  1. Query PTR _services._dns-sd._udp.local to enumerate advertised service types.
//  2. Query PTR for each discovered service type to enumerate service instances.
//  3. Query SRV/TXT/A/AAAA for each instance to resolve host, port, addresses and
//     the free-form TXT key/value banner data.
//
// Queries are sent both to the standard multicast groups (224.0.0.251:5353 and
// [ff02::fb]:5353) and, as a unicast fallback, directly to every host inside the
// requested CIDR — some devices only answer unicast (QU) queries.
package mdns

import (
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	mdnsPort  = 5353
	ipv4Group = "224.0.0.251"
	ipv6Group = "ff02::fb"

	serviceEnumName = "_services._dns-sd._udp.local."
)

// Record is a single answer captured off the wire, tagged with the source
// address it arrived from (used later to correlate A/AAAA with the responder).
type Record struct {
	RR   dns.RR
	From *net.UDPAddr
}

// Client sends mDNS queries over one or more UDP sockets and collects raw
// answer records for a fixed collection window.
type Client struct {
	Timeout   time.Duration
	Interface string // optional: restrict multicast to a single interface name

	mu      sync.Mutex
	records []Record
}

// NewClient creates a Client with the given collection timeout.
func NewClient(timeout time.Duration, iface string) *Client {
	return &Client{Timeout: timeout, Interface: iface}
}

// Records returns a snapshot of all records collected so far.
func (c *Client) Records() []Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Record, len(c.records))
	copy(out, c.records)
	return out
}

func (c *Client) addRecord(rr dns.RR, from *net.UDPAddr) {
	if rr == nil {
		return
	}
	c.mu.Lock()
	c.records = append(c.records, Record{RR: rr, From: from})
	c.mu.Unlock()
}

// listInterfaces returns the network interfaces multicast queries should be
// sent on: either the single interface requested by the user, or every
// up + multicast-capable + non-loopback interface on the host.
func listInterfaces(want string) ([]net.Interface, error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	if want != "" {
		for _, ifi := range all {
			if ifi.Name == want {
				return []net.Interface{ifi}, nil
			}
		}
		return nil, &net.OpError{Op: "list", Err: net.UnknownNetworkError(want)}
	}
	var out []net.Interface
	for _, ifi := range all {
		if ifi.Flags&net.FlagUp == 0 {
			continue
		}
		if ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		if ifi.Flags&net.FlagMulticast == 0 {
			continue
		}
		out = append(out, ifi)
	}
	return out, nil
}
