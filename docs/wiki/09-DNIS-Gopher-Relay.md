# 09 — 100%-DNIS Zero-Knowledge Gopher Relay

The ElysiumX² node serves as a distributed `gopher://` relay and organic search index (`src/transport/gopher-relay.ts`) operating **100% over DNIS with zero IP-relational traffic**.

## Strict Zero-IP Enforcement
- `assertZeroIpRelationalHost` unconditionally rejects IPv4 addresses, IPv6 addresses, and clearnet hostnames.
- Every Gopher directory item (`0`, `1`, `7`, `9`, `h`) must reference a canonical distributed address (`<label>.<14-char-base58>`) accompanied by a valid settled `ZkAcceptanceProof`.
- Standard RFC-1436 Gopher menus are rendered cleanly with distributed IDs and virtual port `70`, routed solely inside garlic cloves on the `dnis-gopher` and `dnis-index` namespaces.
