# mdns-scan

A command-line mDNS/DNS-SD network asset discovery tool written in Go.

## Features

- **mDNS Service Enumeration**: Discovers all advertised service types on the local network via `_services._dns-sd._udp.local` PTR queries.
- **Deep Banner Identification**: Resolves each service instance's full metadata including Name, IPv4/IPv6 addresses, Hostname, TTL, and all TXT record key-value pairs (firmware versions, models, access types, paths, etc.).
- **CIDR Filtering**: Filters discovered assets by IPv4 or IPv6 CIDR range.
- **Port Range Filtering**: Filters services by their SRV port against user-specified port ranges.
- **Dual-Stack**: Full IPv4 and IPv6 support for both multicast and unicast probing.
- **Unicast Fallback**: Sends queries directly to each IP in the CIDR for devices that only respond to unicast (QU) queries.
- **Multiple Output Formats**: Human-readable text (matching reference format) and structured JSON.

## Installation

```bash
go install github.com/muyixiaoxi/mdns-scan@latest
```

Or build from source:

```bash
git clone https://github.com/muyixiaoxi/mdns-scan.git
cd mdns-scan
go build -o mdns-scan .
```

## Usage

```bash
# Basic scan of a /24 subnet, all ports
./mdns-scan -cidr 192.168.1.0/24 -ports 1-65535

# Scan specific ports with longer timeout
./mdns-scan -cidr 192.168.1.0/24 -ports 80,443,5000-6000 -timeout 10s

# IPv6 subnet scan on a specific interface
./mdns-scan -cidr fd00::/64 -ports 1-65535 -iface en0

# JSON output
./mdns-scan -cidr 192.168.1.0/24 -ports 1-65535 -json

# Multiple CIDRs
./mdns-scan -cidr 192.168.1.0/24,10.0.0.0/24 -ports 1-65535
```

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `-cidr` | (required) | Target CIDR(s), comma-separated |
| `-ports` | `1-65535` | Port range filter (e.g. `1-65535`, `80,443,5000-6000`) |
| `-timeout` | `5s` | mDNS collection window duration |
| `-iface` | all | Network interface to use |
| `-json` | false | Output in JSON format |

## Example Output

```
services:
  9/tcp workstation:
    Name=slw-nas [24:5e:be:69:a3:13]
    IPv4=192.168.1.10
    IPv6=fe80::265e:beff:fe69:a313
    Hostname=slw-nas.local
    TTL=10
  5000/tcp http:
    Name=slw-nas
    IPv4=192.168.1.10
    IPv6=fe80::265e:beff:fe69:a313
    Hostname=slw-nas.local
    TTL=10
    path=/
  445/tcp smb:
    Name=slw-nas
    IPv4=192.168.1.10
    IPv6=fe80::265e:beff:fe69:a313
    Hostname=slw-nas.local
    TTL=10
  5000/tcp qdiscover:
    Name=slw-nas
    IPv4=192.168.1.10
    IPv6=fe80::265e:beff:fe69:a313
    Hostname=slw-nas.local
    TTL=10
    accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214
  device-info:
    Name=slw-nas(AFP)
    IPv4=192.168.1.10
    IPv6=fe80::265e:beff:fe69:a313
    Hostname=slw-nas.local
    TTL=10
    model=Xserve
  548/tcp afpovertcp:
    Name=slw-nas(AFP)
    IPv4=192.168.1.10
    IPv6=fe80::265e:beff:fe69:a313
    Hostname=slw-nas.local
    TTL=10
answers:
  PTR:
    _workstation._tcp.local
    _http._tcp.local
    _smb._tcp.local
    _qdiscover._tcp.local
    _device-info._tcp.local
    _afpovertcp._tcp.local
```

## Architecture

```
main.go                  CLI entry: flag parsing, orchestration
internal/
├── mdns/
│   ├── client.go        UDP socket management, interface discovery
│   ├── query.go         DNS query construction (PTR/SRV/TXT/A/AAAA)
│   ├── probe.go         Full discovery cycle (multicast + unicast fallback)
│   └── multicast.go     Multicast group join helpers (IPv4/IPv6)
├── aggregate/
│   └── aggregate.go     Record aggregation, CIDR/port filtering
└── render/
    ├── text.go          Human-readable text output
    └── json.go          Structured JSON output
```

## Limitations

- **Same broadcast domain only**: mDNS (RFC 6762) is link-local multicast and does not cross routers/L3 boundaries unless mDNS reflectors/repeaters are deployed.
- **Large CIDRs**: Unicast fallback is capped at 1024 hosts per CIDR to avoid excessive traffic.
- **Requires network access**: The binary needs permission to send/receive UDP multicast traffic (no root required on most systems).

## Dependencies

- [github.com/miekg/dns](https://github.com/miekg/dns) — Low-level DNS message construction and parsing
- [golang.org/x/net](https://pkg.go.dev/golang.org/x/net) — IPv4/IPv6 multicast group management

## License

MIT
