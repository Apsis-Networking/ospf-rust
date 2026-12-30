# Configuration Reference — `ospf-rust`

`ospfd` reads a declarative **YAML** (`.yaml` / `.yml`) or **JSON** (`.json`) configuration file. Unknown keys are rejected (`deny_unknown_fields`) so typos fail fast at startup or reload.

---

## Minimal Example (IPv4 Point-to-Point)

```yaml
router_id: 10.255.0.1
interfaces:
  - name: lo
    passive: true
  - name: eth0
```

## Full Dual-Stack Example (OSPFv2 + OSPFv3)

```yaml
router_id: 10.255.0.1
area: 0.0.0.0
ipv6: true
redistribute_connected: true
hello_interval: 2
dead_interval: 6

spf_delay:
  init_delay_ms: 50
  short_delay_ms: 100
  long_delay_ms: 2000
  holddown_ms: 2000
  time_to_learn_ms: 500

interfaces:
  - name: lo
    passive: true
  - name: eth0
    cost: 10
    network_type: point-to-point
  - name: eth1
    cost: 20
    hello_interval: 1
    dead_interval: 3
    network_type: point-to-point
```

## JSON Example

```json
{
  "router_id": "10.255.0.1",
  "area": "0.0.0.0",
  "ipv6": false,
  "interfaces": [
    { "name": "lo", "passive": true },
    { "name": "eth0", "cost": 10 }
  ]
}
```

---

## Top-Level Fields

| Field | Type | Required | Default | Description |
| :--- | :--- | :---: | :--- | :--- |
| `router_id` | IPv4 string | Yes | — | 32-bit OSPF Router ID. Must not be `0.0.0.0`. |
| `area` | IPv4 string | No | `0.0.0.0` | Default OSPF area ID for interfaces that do not override `area`. |
| `ipv6` | bool | No | `false` | Enable OSPFv3 (RFC 5340) alongside OSPFv2 (RFC 2328). |
| `restart_helper_secs` | `u16` | No | `0` | Maximum graceful restart assistance for Full neighbors (1–120 seconds). Zero disables assistance. |
| `redistribute_connected` | bool | No | `true` | Advertise connected non-OSPF prefixes as AS-External LSAs. |
| `external_metric_type` | `u8` (`1` or `2`) | No | `2` | External metric type for redistributed routes. |
| `external_metric` | `u32` (24-bit) | No | `20` | External metric value for redistributed routes. |
| `rfc1583_compatibility` | bool | No | `false` | Enable RFC 1583 AS-External cost compatibility (RFC 2328 §16.4.1). |
| `hello_interval` | `u16` (seconds) | No | `2` | Default Hello interval. Must be `>= 1`. |
| `dead_interval` | `u32` (seconds) | No | `6` | Default Router Dead interval. Must be strictly greater than `hello_interval`. |
| `spf_delay` | object | No | See below | IETF RFC 8405 SPF delay backoff timers. |
| `areas` | list | No | `[]` | Per-area settings (stub areas, `no_summary`, default cost, ABR address ranges). |
| `virtual_links` | list | No | `[]` | RFC 2328 §15 virtual links (`transit_area`, `neighbor_router_id`, timers, `auth`). |
| `interfaces` | list | Yes | — | Non-empty list of participating Linux interfaces. Names must be unique. |

## `spf_delay` Fields (RFC 8405)

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `init_delay_ms` | `u64` | `50` | Delay before the first SPF run after a quiet period. |
| `short_delay_ms` | `u64` | `100` | Delay during transient topology bursts (`ShortWait`). |
| `long_delay_ms` | `u64` | `2000` | Delay during sustained instability (`LongWait`). |
| `holddown_ms` | `u64` | `2000` | Quiet period required before resetting back to `Quiet`. |
| `time_to_learn_ms` | `u64` | `500` | Window before escalating from `ShortWait` to `LongWait`. |

## `interfaces[]` Fields

| Field | Type | Required | Default | Description |
| :--- | :--- | :---: | :--- | :--- |
| `name` | string | Yes | — | Linux interface name (e.g. `lo`, `eth0`). Must be non-empty and unique. |
| `area` | IPv4 string | No | Top-level `area` | Per-interface OSPF area override. |
| `cost` | `u16` | No | `10` | OSPF interface metric. Must be `>= 1` on non-passive interfaces. |
| `hello_interval` | `u16` (seconds) | No | Top-level `hello_interval` | Per-interface Hello interval override. |
| `dead_interval` | `u32` (seconds) | No | Top-level `dead_interval` | Per-interface Dead interval override. Must be `> hello_interval`. |
| `retransmit_interval` | `u16` (seconds) | No | `5` | LSA/DBD/LSR retransmission interval (`RxmtInterval`). |
| `transmit_delay` | `u16` (seconds) | No | `1` | Interface transit delay added to LSA age (`InfTransDelay`). |
| `poll_interval` | `u32` (seconds) | No | `120` | NBMA poll interval for down neighbors. |
| `instance_id` | `u8` | No | `0` | OSPFv3 instance on this link. Peers must use the same value. |
| `priority` | `u8` | No | `1` | Router priority for broadcast/NBMA DR/BDR election (`0` = ineligible). |
| `network_type` | enum | No | `point-to-point` | `point-to-point`, `broadcast`, `nbma`, `point-to-multipoint`, or `loopback`. |
| `passive` | bool | No | `false` | Advertise the interface subnet as a stub without sending or accepting Hellos (typical for `lo`). |
| `auth` | object | No | `null` | OSPFv2 authentication (`{ type: null }`, `{ type: simple, password: ... }`, or `{ type: md5, key_id: ..., key: ... }`). |
| `neighbors` | list of IPv4 | No | `[]` | Static neighbor IPv4 addresses for NBMA or Point-to-Multipoint links. |

---

## Validation Rules

`ospfd` rejects the configuration if any of the following hold:
- `router_id` is `0.0.0.0`.
- `hello_interval == 0` or `dead_interval <= hello_interval` (globally or on any interface).
- `interfaces` is empty, contains an empty `name`, or has duplicate interface names.
- Any non-passive interface has `cost == 0`.
- Any unknown key is present in YAML or JSON.

### NSSA

Set `area_type: { type: nssa }` on every router in the area. The area must be
non-backbone and cannot carry a virtual link. With `redistribute_connected: true`,
an internal NSSA router advertises connected networks using Type-7 LSAs.

### OSPFv3 IPsec

Set `ipsec_reqid` to a nonzero Linux XFRM request ID on a participating
interface with `ipv6: true`. The daemon requires ESP transport mode in both
directions on that socket. Provision authenticated ESP security associations
for unicast and multicast traffic in the router namespace before startup.
The operator manages keys, algorithms and rollover. Failure to attach the
policy rejects the socket set. Omit the field for ordinary IPv6 sockets.

### OSPFv3 authentication trailer

An interface may specify `auth_v3` with `sa_id` (16-bit), `key` (shared
secret) and `epoch_file` (absolute path unique to the link and router).
Use a protected persistent directory and restrict the configuration file to
the daemon account. The daemon creates the sequence file with mode 0600
and reserves a new transmit epoch on each bind. Keep it across restarts.
Replace the key if sequence state is lost or restored from a backup.
Use either this mechanism or `ipsec_reqid` on a link. Both require IPv6.

### Area summaries

Each entry under `areas[].ranges` takes an IPv4 or IPv6 `prefix` and an
optional `advertise` flag. The most specific covering range applies in the
source area. The ABR advertises the range at its highest component cost.
Set `advertise: false` to suppress the covered prefixes.

### Timed OSPFv3 key rollover

Within `auth_v3`, use `lifetime` on the primary key and add replacements
under `additional_keys`. Each replacement has a unique `sa_id`, a `key`
and a `lifetime`. Specify times as UTC Unix seconds. Starts are inclusive
and default to zero. Stops are exclusive and default to no expiry.

```yaml
auth_v3:
  sa_id: 1
  key: replace-first-secret
  epoch_file: /var/lib/ospfd/lan.epoch
  lifetime: {stop_generate: 1900000000, stop_accept: 1900000300}
  additional_keys:
    - sa_id: 2
      key: replace-second-secret
      lifetime: {start_accept: 1899999700, start_generate: 1900000000}
```

Keep router clocks synchronized. The newest active signing key wins during
overlap. Receive windows must include their signing windows. Signing windows
must have continuous coverage through the last key. The daemon stops sending
on the link when no signing key is valid.

### NSSA translation

Use `area_type: {type: nssa}` on every router in the area. Border routers
elect a translator using reachability through both the NSSA and the transit
topology. An elected translator continues for 40 seconds after losing the
election by default. To force a translator and aggregate external routes,
configure the NSSA entry on that border router as follows.

```yaml
areas:
  - id: 0.0.0.1
    area_type: {type: nssa}
    translator:
      always: true
      stability_secs: 40
      type7_ranges:
        - {prefix: 198.51.0.0/16, tag: 55}
        - {prefix: 2001:db8:1::/48, advertise: false}
```

The most specific matching Type-7 range controls translation. Suppression
affects the Type-5 advertisements outside the area. The Type-7 components
remain available inside the NSSA.
