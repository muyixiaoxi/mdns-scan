package mdns

import (
	"github.com/miekg/dns"
)

// buildQuery constructs an mDNS query message for the given name and record type.
// Uses QM (multicast response) mode with a standard query header.
func buildQuery(name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.Id = 0 // mDNS queries use ID 0 per RFC 6762
	m.RecursionDesired = false
	m.Question = []dns.Question{{
		Name:   dns.Fqdn(name),
		Qtype:  qtype,
		Qclass: dns.ClassINET,
	}}
	return m
}

// serviceEnumQuery returns the query used to enumerate all advertised service
// types on the link (_services._dns-sd._udp.local PTR).
func serviceEnumQuery() *dns.Msg {
	return buildQuery(serviceEnumName, dns.TypePTR)
}

// instanceQuery returns a PTR query for a concrete service type such as
// _http._tcp.local, which yields the individual service instances.
func instanceQuery(serviceType string) *dns.Msg {
	return buildQuery(serviceType, dns.TypePTR)
}

// resolveQueries returns the SRV/TXT/A/AAAA queries used to fully resolve a
// service instance or host name.
func resolveQueries(name string) []*dns.Msg {
	return []*dns.Msg{
		buildQuery(name, dns.TypeSRV),
		buildQuery(name, dns.TypeTXT),
		buildQuery(name, dns.TypeA),
		buildQuery(name, dns.TypeAAAA),
	}
}
