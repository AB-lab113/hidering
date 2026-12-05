# HIDERING DNS seed configuration — `hidering.org`

The HIDERING daemon discovers initial mainnet peers by resolving a fixed
list of hostnames (compiled into the binary) to A records, then connecting
to the returned IPs on the P2P port `19740`. Since 5 Dec 2026 (M-6b) the
binary also carries two fallback IPs, which it adds next to the DNS
answers (see "IP fallback in the binary" below).

## Hostnames the daemon queries

Defined in `src/p2p/net_node.h` (`m_seed_nodes_list`):

| Host | Purpose |
| --- | --- |
| `seed1.hidering.org` | Primary Flux instance (currently `hideringseed1`) |
| `seed2.hidering.org` | Reserved for second instance |
| `seed3.hidering.org` | Reserved for third instance |
| `seed4.hidering.org` | Reserved for fourth instance |

The daemon resolves all four in parallel with a `CRYPTONOTE_DNS_TIMEOUT_MS`
deadline. Names that don't resolve are silently skipped. Until additional
seeds are deployed, only `seed1` needs to exist.

## Records to create at the registrar

For each hostname above:

| Type | Name | Value | TTL |
| --- | --- | --- | --- |
| `A` | `seed1` | live Flux IP of `hideringseed1` (see below) | **300** |
| `A` | `seed2` | (omit until seed2 is deployed) | 300 |
| `A` | `seed3` | (omit until seed3 is deployed) | 300 |
| `A` | `seed4` | (omit until seed4 is deployed) | 300 |

A single hostname may carry multiple A records (round-robin). The daemon
iterates every IP returned. Use this for redundancy if a single Flux app
runs multiple instances.

### Source of truth for the seed1 IP

Flux re-schedules an app onto a different node on every delete/recreate
(observed: 3 distinct IPs in one session). Always pull the current IP
from the Flux API before updating the A record:

```
curl -s https://api.runonflux.io/apps/location/hideringseed1 \
  | jq -r '.data[0].ip'
```

Today (2026-05-04) this returns `149.154.177.170`.

### TTL = 300 s

Five-minute TTL keeps DNS propagation aligned with how often Flux can
move the app. Lower TTL is wasteful (lookup latency), higher TTL leaves
new clients pointing at a dead IP for longer than needed.

### DNSSEC

`hidering.org` is DNSSEC-signed (DS published June 2026). Since M-6
(June 2026) the daemon drops a seed answer whose signature is bogus
(`avail && !valid` in `net_node.inl`). That check only works since M-6b
(5 Dec 2026), which removed libunbound's `val-permissive-mode` from
`src/common/dns_utils.cpp`: in that mode a bogus answer was reported as
"no DNSSEC" and accepted. Unsigned zones still resolve. Keep the zone
signed: an expired or broken signature now makes the seeds unusable
through DNS, and new nodes then fall back to the IPs below.

## Operations runbook

### Flux re-scheduled `hideringseed1` — what do I update?

1. Re-fetch the new IP: `curl -s https://api.runonflux.io/apps/location/hideringseed1 | jq -r '.data[0].ip'`
2. Update the `seed1.hidering.org` A record at the registrar to the new IP.
3. Wait for TTL (≤ 5 min). Verify with `dig +short seed1.hidering.org`.

### Adding seed2 (or 3, or 4)

1. Deploy a new Flux app (use a distinct name, e.g. `hideringseed2`) with
   the same Docker image as `hideringseed1`.
2. Pull its IP from `https://api.runonflux.io/apps/location/hideringseed2`.
3. Create the A record `seed2.hidering.org → <ip>`, TTL 300.
4. No daemon change required — the binary already queries seed1..4.

### A user is behind a network that blocks DNS resolution

Tell them to start the daemon with explicit seed pinning:

```
hideringd --seed-node <ip>:19740
```

…using any current Flux IP (or a known-good community node).

### Verify what the daemon will see

```
dig +short seed1.hidering.org
dig +short seed2.hidering.org seed3.hidering.org seed4.hidering.org
```

Anything that resolves becomes a bootstrap peer. Anything that doesn't
is logged at `MWARNING` level and skipped — non-fatal.

## IP fallback in the binary

Until 5 Dec 2026 `net_node.inl::get_ip_seed_nodes()` returned an empty
set for mainnet: the seeds ran on Flux, and a hardcoded
`149.154.177.90:19740` had aged out the moment Flux moved the app.

Since M-6b it returns seed1 and seed2 as resolved on 5 Dec 2026
(`135.125.243.137:19740`, `207.180.211.96:19740`). The seeds now run on
fixed VPS, and a forged DNS answer, now dropped, must not leave a fresh
node without any seed. The daemon adds them when DNS yields fewer than
`MIN_WANTED_SEED_NODES` (12) seeds, so in practice always, next to the
DNS answers (duplicates are dropped); it also tries them when no seed
peer answers. If a seed host moves, update both the A record and these
literals (the literals change only with a release): until then, nodes
keep trying the old address too.

If DNS fails, the fallback hosts are down, the user gave no
`--seed-node` and the daemon has no cached peers from a prior run,
bootstrap still fails.

## Automation hint (optional)

A small script can keep the A record in sync with Flux. Pseudocode for
Cloudflare's API:

```bash
# expects $CF_API_TOKEN, $CF_ZONE_ID, $CF_RECORD_ID for seed1.hidering.org
new_ip=$(curl -s https://api.runonflux.io/apps/location/hideringseed1 | jq -r '.data[0].ip')
curl -X PATCH \
  -H "Authorization: Bearer $CF_API_TOKEN" \
  -H "Content-Type: application/json" \
  "https://api.cloudflare.com/client/v4/zones/$CF_ZONE_ID/dns_records/$CF_RECORD_ID" \
  --data "{\"content\":\"$new_ip\",\"ttl\":300,\"type\":\"A\",\"name\":\"seed1.hidering.org\"}"
```

Run hourly via cron on a host with the API token. Adjust for the
registrar in use; most registrars expose an equivalent record-update
endpoint.
