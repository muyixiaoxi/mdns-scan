// Package render formats aggregated service results for output.
package render

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/muyixiaoxi/mdns-scan/internal/aggregate"
)

// Text writes the human-readable output matching the reference format
// to the given writer.
func Text(w io.Writer, result aggregate.Result) {
	fmt.Fprintln(w, "services:")

	// Sort services for stable output: by port, then service type.
	svcs := make([]aggregate.Service, len(result.Services))
	copy(svcs, result.Services)
	sort.Slice(svcs, func(i, j int) bool {
		if svcs[i].Port != svcs[j].Port {
			return svcs[i].Port < svcs[j].Port
		}
		return svcs[i].ServiceType < svcs[j].ServiceType
	})

	for _, svc := range svcs {
		typeName := cleanServiceType(svc.ServiceType)
		if svc.Port > 0 {
			fmt.Fprintf(w, "  %d/%s %s:\n", svc.Port, svc.Proto, typeName)
		} else {
			fmt.Fprintf(w, "  %s:\n", typeName)
		}
		fmt.Fprintf(w, "    Name=%s\n", svc.Name)
		for _, ip := range svc.IPv4 {
			fmt.Fprintf(w, "    IPv4=%s\n", ip.String())
		}
		for _, ip := range svc.IPv6 {
			fmt.Fprintf(w, "    IPv6=%s\n", ip.String())
		}
		if svc.Hostname != "" {
			fmt.Fprintf(w, "    Hostname=%s\n", strings.TrimSuffix(svc.Hostname, "."))
		}
		fmt.Fprintf(w, "    TTL=%d\n", svc.TTL)
		// TXT key-value pairs — the "deep banner"
		if len(svc.TXT) > 0 {
			// Print as comma-separated pairs if multiple, or individual lines
			if len(svc.TXT) > 3 {
				// Dense format for many keys (like qdiscover)
				var pairs []string
				for k, v := range svc.TXT {
					if v != "" {
						pairs = append(pairs, fmt.Sprintf("%s=%s", k, v))
					} else {
						pairs = append(pairs, k)
					}
				}
				sort.Strings(pairs)
				fmt.Fprintf(w, "    %s\n", strings.Join(pairs, ","))
			} else {
				// Sparse format for few keys
				keys := make([]string, 0, len(svc.TXT))
				for k := range svc.TXT {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					if svc.TXT[k] != "" {
						fmt.Fprintf(w, "    %s=%s\n", k, svc.TXT[k])
					} else {
						fmt.Fprintf(w, "    %s\n", k)
					}
				}
			}
		}
	}

	// answers section: list all discovered PTR types
	fmt.Fprintln(w, "answers:")
	fmt.Fprintln(w, "  PTR:")
	ptrs := make([]string, len(result.PTRs))
	copy(ptrs, result.PTRs)
	sort.Strings(ptrs)
	for _, p := range ptrs {
		fmt.Fprintf(w, "    %s\n", strings.TrimSuffix(p, "."))
	}
}

// cleanServiceType strips the "_" prefix and ".local." suffix to produce a
// human-friendly label like "http" or "workstation".
func cleanServiceType(st string) string {
	// e.g. "_http._tcp.local." -> "http"
	st = strings.TrimSuffix(st, ".")
	st = strings.TrimSuffix(st, ".local")
	parts := strings.Split(st, ".")
	if len(parts) >= 1 {
		return strings.TrimPrefix(parts[0], "_")
	}
	return st
}
