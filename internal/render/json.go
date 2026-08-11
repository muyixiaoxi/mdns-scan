package render

import (
	"encoding/json"
	"io"
	"strings"

	"github.com/muyixiaoxi/mdns-scan/internal/aggregate"
)

// jsonService mirrors aggregate.Service but with JSON-friendly field names
// and stringified IPs, for stable serialization.
type jsonService struct {
	ServiceType string            `json:"serviceType"`
	Port        uint16            `json:"port"`
	Proto       string            `json:"proto"`
	Name        string            `json:"name"`
	Hostname    string            `json:"host"`
	IPv4        []string          `json:"ipv4,omitempty"`
	IPv6        []string          `json:"ipv6,omitempty"`
	TTL         uint32            `json:"ttl"`
	TXT         map[string]string `json:"txt,omitempty"`
}

type jsonResult struct {
	Services []jsonService `json:"services"`
	PTRs     []string      `json:"ptrs"`
}

// JSON writes the structured JSON representation of result to w.
func JSON(w io.Writer, result aggregate.Result) error {
	out := jsonResult{PTRs: make([]string, 0, len(result.PTRs))}
	for _, p := range result.PTRs {
		out.PTRs = append(out.PTRs, strings.TrimSuffix(p, "."))
	}
	for _, svc := range result.Services {
		js := jsonService{
			ServiceType: cleanServiceType(svc.ServiceType),
			Port:        svc.Port,
			Proto:       svc.Proto,
			Name:        svc.Name,
			Hostname:    strings.TrimSuffix(svc.Hostname, "."),
			TTL:         svc.TTL,
			TXT:         svc.TXT,
		}
		for _, ip := range svc.IPv4 {
			js.IPv4 = append(js.IPv4, ip.String())
		}
		for _, ip := range svc.IPv6 {
			js.IPv6 = append(js.IPv6, ip.String())
		}
		out.Services = append(out.Services, js)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
