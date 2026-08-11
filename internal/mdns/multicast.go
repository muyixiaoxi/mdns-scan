package mdns

import (
	"errors"
	"net"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

var errNoSocket = errors.New("mdns: could not open any multicast socket")

// joinGroup joins the multicast group on the given interface, handling both
// IPv4 and IPv6.
func joinGroup(conn *net.UDPConn, ifi *net.Interface, group net.IP) error {
	if group.To4() != nil {
		p := ipv4.NewPacketConn(conn)
		return p.JoinGroup(ifi, &net.UDPAddr{IP: group})
	}
	p := ipv6.NewPacketConn(conn)
	return p.JoinGroup(ifi, &net.UDPAddr{IP: group})
}
