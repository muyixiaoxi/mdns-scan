package aggregate

import (
	"net"
	"strings"
)

const serviceEnumName = "_services._dns-sd._udp.local."

func getOrCreate(m map[string]*Service, key string) *Service {
	if s, ok := m[key]; ok {
		return s
	}
	s := &Service{responders: map[string]bool{}}
	m[key] = s
	return s
}

// instanceLabel extracts the human-readable service instance label — the
// part before the first "._<proto>." — and DNS-unescapes it so shell escape
// sequences like "\ " or "\231" don't leak into user-facing output.
func instanceLabel(instanceFQDN string) string {
	// Manual split respecting DNS backslash escapes.
	var label strings.Builder
	i := 0
	for i < len(instanceFQDN) {
		c := instanceFQDN[i]
		if c == '\\' && i+1 < len(instanceFQDN) {
			// Numeric escape \DDD or literal \x
			if i+3 < len(instanceFQDN) && isDigit(instanceFQDN[i+1]) && isDigit(instanceFQDN[i+2]) && isDigit(instanceFQDN[i+3]) {
				n := int(instanceFQDN[i+1]-'0')*100 + int(instanceFQDN[i+2]-'0')*10 + int(instanceFQDN[i+3]-'0')
				label.WriteByte(byte(n))
				i += 4
				continue
			}
			label.WriteByte(instanceFQDN[i+1])
			i += 2
			continue
		}
		if c == '.' {
			break
		}
		label.WriteByte(c)
		i++
	}
	return label.String()
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// serviceTypeOf drops the leftmost label to recover the parent service type
// from an instance FQDN like "slw-nas._http._tcp.local." → "_http._tcp.local."
func serviceTypeOf(instance string) string {
	// Respect backslash escapes when finding the boundary.
	i := 0
	for i < len(instance) {
		if instance[i] == '\\' {
			if i+3 < len(instance) && isDigit(instance[i+1]) && isDigit(instance[i+2]) && isDigit(instance[i+3]) {
				i += 4
				continue
			}
			i += 2
			continue
		}
		if instance[i] == '.' {
			return instance[i+1:]
		}
		i++
	}
	return instance
}

func extractProto(serviceType string) string {
	if strings.Contains(serviceType, "._tcp.") {
		return "tcp"
	}
	if strings.Contains(serviceType, "._udp.") {
		return "udp"
	}
	return "tcp"
}

func appendIPUnique(list []net.IP, ip net.IP) []net.IP {
	for _, existing := range list {
		if existing.Equal(ip) {
			return list
		}
	}
	return append(list, ip)
}

func portInRange(port, min, max uint16) bool {
	if min == 0 && max == 0 {
		return true
	}
	// A service still without a resolved SRV port is kept only when the range
	// is fully open — otherwise it fails filtering.
	if port == 0 {
		return min <= 1 && max >= 65535
	}
	return port >= min && port <= max
}

func ipMatchesCIDR(v4, v6 []net.IP, cidrs []*net.IPNet) bool {
	if len(cidrs) == 0 {
		return true
	}
	for _, cidr := range cidrs {
		for _, ip := range v4 {
			if cidr.Contains(ip) {
				return true
			}
		}
		for _, ip := range v6 {
			if cidr.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func noteResponder(s *Service, from *net.UDPAddr) {
	if from == nil {
		return
	}
	if s.responders == nil {
		s.responders = map[string]bool{}
	}
	s.responders[from.IP.String()] = true
}

func sameResponder(s *Service, from *net.UDPAddr) bool {
	if from == nil || len(s.responders) == 0 {
		return true // no info to reject on — accept optimistically
	}
	return s.responders[from.IP.String()]
}
