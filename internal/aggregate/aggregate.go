// Package aggregate collects raw mDNS records into structured service
// instances and applies CIDR / port-range filtering.
package aggregate

import (
	"net"
	"strings"

	"github.com/miekg/dns"

	mdns "github.com/muyixiaoxi/mdns-scan/internal/mdns"
)

// Service is a fully-resolved mDNS service instance, aggregated from PTR, SRV,
// TXT, A and AAAA records.
type Service struct {
	ServiceType  string // e.g. "_http._tcp.local."
	InstanceName string // e.g. "slw-nas._http._tcp.local."
	Name         string // human-readable instance label, e.g. "slw-nas"
	Port         uint16
	Proto        string // "tcp" or "udp"
	Hostname     string // e.g. "slw-nas.local."
	IPv4         []net.IP
	IPv6         []net.IP
	TTL          uint32
	TXT          map[string]string // TXT key/value pairs — the deep banner

	// responders holds the source addresses that answered for this instance.
	// Several distinct devices can share a hostname (e.g. "MacBook-Pro.local"),
	// so address records are only attached when they came from a responder
	// already associated with this instance.
	responders map[string]bool
}

// Result is the full aggregated output of a probe.
type Result struct {
	Services []Service
	PTRs     []string // all discovered service types
}

// Aggregate groups the raw records from a probe by service instance and
// returns the result filtered to the given CIDRs and port range. Empty cidrs
// or a zero port range mean "no filter".
func Aggregate(records []mdns.Record, cidrs []*net.IPNet, portMin, portMax uint16) Result {
	typeSet := map[string]bool{}
	instances := map[string]*Service{} // key = instance FQDN

	// Pass 1: PTR records name the service types and their instances.
	for _, rec := range records {
		rr, ok := rec.RR.(*dns.PTR)
		if !ok {
			continue
		}
		if rr.Hdr.Name == serviceEnumName {
			typeSet[rr.Ptr] = true
			continue
		}
		svc := getOrCreate(instances, rr.Ptr)
		svc.ServiceType = rr.Hdr.Name
		svc.InstanceName = rr.Ptr
		svc.TTL = rr.Hdr.Ttl
		svc.Name = instanceLabel(rr.Ptr)
		svc.Proto = extractProto(rr.Hdr.Name)
		noteResponder(svc, rec.From)
	}

	// Pass 2: SRV gives host+port, TXT gives the banner.
	for _, rec := range records {
		switch rr := rec.RR.(type) {
		case *dns.SRV:
			svc := getOrCreate(instances, rr.Hdr.Name)
			if svc.InstanceName == "" {
				svc.InstanceName = rr.Hdr.Name
				svc.Name = instanceLabel(rr.Hdr.Name)
				svc.ServiceType = serviceTypeOf(rr.Hdr.Name)
				svc.Proto = extractProto(rr.Hdr.Name)
			}
			svc.Port = rr.Port
			svc.Hostname = rr.Target
			if svc.TTL == 0 {
				svc.TTL = rr.Hdr.Ttl
			}
			noteResponder(svc, rec.From)
		case *dns.TXT:
			svc := getOrCreate(instances, rr.Hdr.Name)
			if svc.InstanceName == "" {
				svc.InstanceName = rr.Hdr.Name
				svc.Name = instanceLabel(rr.Hdr.Name)
				svc.ServiceType = serviceTypeOf(rr.Hdr.Name)
				svc.Proto = extractProto(rr.Hdr.Name)
			}
			if svc.TXT == nil {
				svc.TXT = map[string]string{}
			}
			for _, t := range rr.Txt {
				if k, v, ok := strings.Cut(t, "="); ok {
					svc.TXT[k] = v
				} else if t != "" {
					svc.TXT[t] = ""
				}
			}
			if svc.TTL == 0 {
				svc.TTL = rr.Hdr.Ttl
			}
			noteResponder(svc, rec.From)
		}
	}

	// Pass 3: attach addresses, matching on hostname and responder identity.
	for _, rec := range records {
		switch rr := rec.RR.(type) {
		case *dns.A:
			for _, svc := range instances {
				if svc.Hostname == rr.Hdr.Name && sameResponder(svc, rec.From) {
					svc.IPv4 = appendIPUnique(svc.IPv4, rr.A)
				}
			}
		case *dns.AAAA:
			for _, svc := range instances {
				if svc.Hostname == rr.Hdr.Name && sameResponder(svc, rec.From) {
					svc.IPv6 = appendIPUnique(svc.IPv6, rr.AAAA)
				}
			}
		}
	}

	ptrs := make([]string, 0, len(typeSet))
	for t := range typeSet {
		ptrs = append(ptrs, t)
	}

	services := make([]Service, 0, len(instances))
	for _, svc := range instances {
		if !portInRange(svc.Port, portMin, portMax) {
			continue
		}
		if !ipMatchesCIDR(svc.IPv4, svc.IPv6, cidrs) {
			continue
		}
		services = append(services, *svc)
	}

	return Result{Services: services, PTRs: ptrs}
}
