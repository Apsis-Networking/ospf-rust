# RFC Compliance Matrix — `ospf-rust`

Status values: **Implemented**, **Partial**, or **Unimplemented**. A feature is
only marked Implemented when the protocol behavior, not just the packet codec,
is present in the daemon.

| RFC / Section | Feature | Status |
| :--- | :--- | :--- |
| RFC 2328 §A.3 | OSPFv2 packet header, Hello, DBD, LSR, LSU, LSAck codecs | Implemented |
| RFC 2328 §A.4 | Router-LSA (1), Network-LSA (2), Summary-LSA (3/4), AS-External-LSA (5) codecs | Implemented |
| RFC 1008 | Fletcher-16 LSA checksum | Implemented |
| RFC 2328 §9, §10 | Interface & Neighbor FSM (Down → Attempt → Init → 2-Way → ExStart → Exchange → Loading → Full) | Implemented |
| RFC 2328 §10 | Complete Neighbor FSM events/actions (`TwoWay`, `AdjOK`, `NegotiationDone`, `SequenceNumberMismatch`, retransmission) | Implemented |
| RFC 2328 §9.4 | Broadcast DR/BDR election and adjacency eligibility rules | Implemented |
| RFC 2328 §12.4.2 | Network-LSA origination | Implemented |
| RFC 2328 §3, §12.4.3, §16.2 | Multi-area routing, ABR behavior, Summary-LSA origination and processing | Implemented |
| RFC 2328 §3.6 | Stub areas | Implemented |
| RFC 2328 §15 | Virtual links | Implemented |
| RFC 3101 | NSSA areas and Type-7 LSAs | Partial |
| RFC 2328 §12.4.4 | AS-External redistribution of connected routes | Implemented |
| RFC 2328 §16.4 | AS-External forwarding-address handling and Type-2 metric tie-breaking | Implemented |
| RFC 2328 §13 | Reliable flooding: LSAck processing, retransmission lists, MaxAge propagation/flush | Implemented |
| RFC 2328 §14 | LSA refresh (`LSRefreshTime`) and premature aging | Implemented |
| RFC 2328 Appendix D | OSPFv2 authentication (AuType 1 simple, AuType 2 MD5) | Implemented |
| RFC 2328 §9 | Point-to-multipoint and NBMA interface support | Implemented |
| RFC 2328 §12, §13 | LSDB aging, MaxAge flush, reliable flooding, LSAck | Implemented |
| RFC 2328 §16 | Dijkstra SPF with ECMP & sorted-vector RIB diff | Implemented |
| RFC 8405 | IETF SPF delay backoff algorithm | Implemented |
| RFC 5340 | OSPFv3 IPv6 packet & LSA codecs (0x2001/0x0008/0x2009) | Implemented |
| RFC 5340 §4 | OSPFv3 LSDB, SPF, and IPv6 FIB installation | Partial |
| RFC 5340 §4 | OSPFv3 broadcast/DR/BDR and Network-LSA (0x2002) | Partial |
| RFC 5340 §4 | OSPFv3 Inter-Area-Prefix (0x2003), Inter-Area-Router (0x2004), AS-External (0x4005), and NSSA (0x2007) LSAs | Implemented |
| RFC 5340 §4 | OSPFv3 multiple areas, ABR/ASBR behavior, and external redistribution | Partial |
| RFC 5340 §4 | OSPFv3 instance ID configuration and nonzero instance handling | Implemented |
| RFC 5340 §4 | OSPFv3 ECMP IPv6 FIB installation | Implemented |
| RFC 4552 | OSPFv3 IPsec authentication with operator-provisioned ESP transport SAs | Partial |
| RFC 7166 | OSPFv3 Authentication Trailer | Partial |
| RFC 2328 §8.2 | Incoming OSPFv2 TTL=1 and on-link source validation | Implemented |
| RFC 5340 | Incoming OSPFv3 hop-limit=1 and on-link source validation | Implemented |
| RFC 3623 / RFC 5187 | OSPFv2/OSPFv3 graceful restart | Partial |

## Operational and Security Hardening (Not RFC Compliance)

| Area | Feature | Status |
| :--- | :--- | :--- |
| Control plane | Unix control-socket permissions, peer credential checks, and request authorization | Implemented |
| Control plane | Bounded RPC reads, request timeouts, and non-blocking connection handling | Partial |
| Control plane | Accurate reload result reporting and cancellation of replaced socket tasks | Partial |
| Process | Privilege/capability drop after opening raw sockets and netlink | Unimplemented |
| Process | Seccomp/sandboxing for the daemon process | Unimplemented |
| Resource control | Neighbor/LSDB size limits, packet rate limiting, and SPF churn protection | Unimplemented |
| Kernel events | Runtime interface/link-state and address-change monitoring via rtnetlink | Unimplemented |

## Scope of partial implementations

- RFC 3101 supports N-bit negotiation, area-scoped Type-7 flooding and routes, connected redistribution, and P-bit translation by the highest reachable ABR. Translator stability timers, forced translator roles and Type-7 address ranges remain open.
- OSPFv3 supports inter-area summaries, ASBR reachability, E1/E2 connected redistribution and NSSA translation. IPv6 range aggregation and multiple competing inter-area ASBR paths remain open. Broadcast links elect a DR and BDR by router ID, manage ff02::6 membership and use Network-LSAs for transit SPF. Network-referenced prefix aggregation remains open.
- OSPFv3 database exchange and flooding separate link, area and AS scopes. Local LSAs refresh and obsolete advertisements flush. Reliable retransmission and database exchange pagination remain open.
- RFC 4552 uses mandatory inbound and outbound XFRM socket policies. Security associations are externally provisioned. Live ESP interoperability remains unverified.
- RFC 7166 supports one HMAC-SHA-256 association per link, authenticated source addresses, per-type replay checks and persistent transmit epochs. Timed key rollover and multiple simultaneous receive keys remain open.
- Graceful restart helpers honor link-local grace requests from Full neighbors until expiry, flush or a received topology change. Local process restart with forwarding-state preservation and full database resynchronization remain open.
- RPC framing and deadlines are bounded. Concurrent handling and reload result reporting remain open.
