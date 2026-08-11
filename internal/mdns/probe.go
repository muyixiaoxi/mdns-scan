package mdns

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// sender is one outbound path: an ephemeral UDP socket bound to a concrete
// interface address. Multicast-bound sockets cannot reliably send on all
// platforms (notably darwin), so sends always originate from these sockets
// while group-bound sockets are used only to receive multicast replies.
type sender struct {
	conn *net.UDPConn
	v4   bool
	zone string // interface name, needed to scope IPv6 link-local destinations
}

// Probe runs a full mDNS discovery cycle over the collection window:
// it enumerates service types, resolves the instances they point at, and
// additionally sends every query as unicast directly to each target address
// as a fallback for devices that only answer unicast (QU) queries. It blocks
// until the timeout elapses, then returns all captured records.
func (c *Client) Probe(ctx context.Context, targets []net.IP) ([]Record, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	var wg sync.WaitGroup

	// Receive-only sockets bound to the mDNS port and joined to the groups.
	// These capture multicast answers addressed to the whole link.
	if sock, err := c.openMulticast(net.ParseIP(ipv4Group), "udp4"); err == nil && sock != nil {
		wg.Add(1)
		go func() { defer wg.Done(); c.listen(ctx, sock) }()
	}
	if sock, err := c.openMulticast(net.ParseIP(ipv6Group), "udp6"); err == nil && sock != nil {
		wg.Add(1)
		go func() { defer wg.Done(); c.listen(ctx, sock) }()
	}

	// Send sockets, one per usable interface address. They also receive the
	// unicast replies that come back to their ephemeral port.
	senders := c.openSenders()
	if len(senders) == 0 {
		return nil, errNoSocket
	}
	for _, s := range senders {
		wg.Add(1)
		go func(conn *net.UDPConn) { defer wg.Done(); c.listen(ctx, conn) }(s.conn)
	}

	group4 := net.ParseIP(ipv4Group)
	group6 := net.ParseIP(ipv6Group)

	// broadcast sends a query to the multicast group on every interface, and
	// unicast to every requested target address.
	broadcast := func(msg *dns.Msg) {
		buf, err := msg.Pack()
		if err != nil {
			return
		}
		for _, s := range senders {
			if s.v4 {
				_, _ = s.conn.WriteToUDP(buf, &net.UDPAddr{IP: group4, Port: mdnsPort})
			} else {
				_, _ = s.conn.WriteToUDP(buf, &net.UDPAddr{IP: group6, Port: mdnsPort, Zone: s.zone})
			}
		}
		for _, ip := range targets {
			isV4 := ip.To4() != nil
			for _, s := range senders {
				if s.v4 != isV4 {
					continue
				}
				dst := &net.UDPAddr{IP: ip, Port: mdnsPort}
				if !isV4 && ip.IsLinkLocalUnicast() {
					dst.Zone = s.zone
				}
				_, _ = s.conn.WriteToUDP(buf, dst)
				break // one sender per family is enough for unicast
			}
		}
	}

	// Step 1: enumerate the service types advertised on the link.
	broadcast(serviceEnumQuery())

	// Then follow up on whatever arrives: PTRs from the enum query name new
	// service types to query, PTRs from those name instances to resolve.
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	askedType := map[string]bool{}
	askedInst := map[string]bool{}

	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return c.Records(), nil
		case <-ticker.C:
			for _, rec := range c.Records() {
				rr, ok := rec.RR.(*dns.PTR)
				if !ok {
					continue
				}
				if rr.Hdr.Name == serviceEnumName {
					if !askedType[rr.Ptr] {
						askedType[rr.Ptr] = true
						broadcast(instanceQuery(rr.Ptr))
					}
					continue
				}
				if !askedInst[rr.Ptr] {
					askedInst[rr.Ptr] = true
					for _, q := range resolveQueries(rr.Ptr) {
						broadcast(q)
					}
				}
			}
		}
	}
}

// openSenders creates one ephemeral send socket per usable interface address
// (IPv4 and IPv6 link-local), which is how multicast queries actually leave
// the host on a chosen interface.
func (c *Client) openSenders() []sender {
	ifaces, err := listInterfaces(c.Interface)
	if err != nil {
		return nil
	}
	var out []sender
	for _, ifi := range ifaces {
		addrs, err := ifi.Addrs()
		if err != nil {
			continue
		}
		var got4, got6 bool
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipNet.IP
			if ip.To4() != nil && !got4 {
				if conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip}); err == nil {
					out = append(out, sender{conn: conn, v4: true, zone: ifi.Name})
					got4 = true
				}
			} else if ip.To4() == nil && ip.IsLinkLocalUnicast() && !got6 {
				if conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: ip, Zone: ifi.Name}); err == nil {
					out = append(out, sender{conn: conn, v4: false, zone: ifi.Name})
					got6 = true
				}
			}
		}
	}
	return out
}

// openMulticast creates a UDP socket bound to the mDNS port and joins the
// given multicast group. It tries each candidate interface until one accepts
// the bind (interfaces without a matching-family address typically fail),
// then joins the group on the remaining interfaces so answers from any link
// are captured.
func (c *Client) openMulticast(group net.IP, network string) (*net.UDPConn, error) {
	ifaces, err := listInterfaces(c.Interface)
	if err != nil || len(ifaces) == 0 {
		return nil, errNoSocket
	}

	var conn *net.UDPConn
	bound := -1
	for i := range ifaces {
		conn, err = net.ListenMulticastUDP(network, &ifaces[i], &net.UDPAddr{IP: group, Port: mdnsPort})
		if err == nil && conn != nil {
			bound = i
			break
		}
	}
	if conn == nil {
		return nil, errNoSocket
	}
	for i := range ifaces {
		if i == bound {
			continue
		}
		_ = joinGroup(conn, &ifaces[i], group)
	}
	return conn, nil
}

// listen reads packets off sock until ctx is done, parsing each as a DNS
// message and recording every answer and additional record it carries.
func (c *Client) listen(ctx context.Context, sock *net.UDPConn) {
	go func() {
		<-ctx.Done()
		sock.Close()
	}()

	buf := make([]byte, 65536)
	for {
		n, from, err := sock.ReadFromUDP(buf)
		if err != nil {
			return
		}
		msg := new(dns.Msg)
		if err := msg.Unpack(buf[:n]); err != nil {
			continue
		}
		for _, rr := range msg.Answer {
			c.addRecord(rr, from)
		}
		for _, rr := range msg.Extra {
			c.addRecord(rr, from)
		}
	}
}
