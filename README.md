<p align="center">
  <img src="./readme_asset/banner.png" alt="Project banner" width="100%" />
</p>

<p align="center">
  <strong>The Open Home For You’re Sites | In Open Source We Trust</strong>
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#getting-started">Getting Started</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="#contributing">Contributing</a>
</p>

<p align="center">
  <a href="https://github.com/netgoat-xyz/netgoat">
    <img src="https://img.shields.io/github/stars/netgoat-xyz/netgoat?style=flat-square&color=292D32" />
  </a>
  <a href="https://github.com/netgoat-xyz/netgoat/blob/main/LICENSE">
    <img src="https://img.shields.io/github/license/netgoat-xyz/netgoat?style=flat-square&color=292D32" />
  </a>
</p>

The NetGoat Stream Server is the small control plane between MongoDB and the
edge. It polls domains, upstreams, WAF rules, users, zero-trust state, plugins,
and agent runtime settings from MongoDB, then publishes normalized, immutable
snapshots to polling agents and the authoritative DNS service. It does not
require MongoDB to start: a mounted seed file is loaded first and MongoDB is
retried in the background.

## Features

- **Normalized snapshots from MongoDB.** Rebuilds cached response bodies for
  domains, users, agent config, WAF rules, and DNS zones on each poll.
- **Seed-file startup fallback.** Serves `SEED_FILE` (max 10 MiB) while MongoDB
  is unavailable and keeps the last valid in-memory snapshot if the database
  disconnects.
- **Separate, non-interchangeable credentials.** Read keys, the config write
  key, the DNS snapshot key, and the WAF stats key are checked independently
  and fail closed when unset.
- **Abuse-detection policy publishing.** Validates and clamps numeric limits,
  canonicalizes IPv4/IPv6/CIDR allowlist entries (deduplicated, at most 64),
  and publishes the policy to agents through `/domains` and `/agent-config`.
- **WAFL 1.0 validation.** Parses and type-checks WAFL boolean expressions
  directly and publishes the original expression unchanged to the Go agent.
  Database actions are limited to `ALLOW`, `BLOCK`, `LOG`, and `CHALLENGE`.
  An invalid rule keeps the previous snapshot active.
- **Explicit replacement signals.** `users_configured`,
  `user_domains_configured`, and `plugins_configured` let operators replace
  agent-side collections intentionally, including with an empty list.
- **DNS and WAF stats egress.** Serves an active-zone snapshot for the
  authoritative DNS service and accepts per-rule evaluation statistics.
- **No secret leakage.** All responses are `Cache-Control: no-store` because
  snapshots can contain TLS private keys; MongoDB credentials are redacted from
  logs.
- **CAS awareness.** `/health` and `/domains` expose `cas_enabled` so clients
  can decide whether to surface CAS.
- **Safe input handling.** Request bodies are size- and media-type checked,
  identifiers are bounded, and `SIGINT`/`SIGTERM` drain in-flight work and
  disconnect MongoDB gracefully.

## Architecture

### Data flow

```text
MongoDB ──poll every POLL_INTERVAL──▶ normalize + validate ──▶ cached JSON bodies
SEED_FILE ──startup fallback───────▶ normalize + validate ──▶ cached JSON bodies
                                                                      │
          Agents and DNS ◀── read routes with dedicated credentials ──┘
```

The server is a single Bun HTTP process (`server.ts`). There is no Redis: all
snapshots live in process memory and are served from pre-serialized cached
bodies. The production image compiles `server.ts` into a single binary with
`bun build --compile --minify` on Alpine.

### Authentication model

Three independent credential classes exist and never fall back to one another:

| Credential | Environment | Headers accepted | Grants |
| --- | --- | --- | --- |
| Read keys | `API_KEY`, `DIAMOND_KEY` | `X-API-Key`, `Authorization: Bearer`, `X-Diamond-Key`, `X-Zero-Trust-Key` | `GET /domains`, `/users`, `/agent-config` |
| Config write key | `CONFIG_WRITE_KEY` | `X-Config-Write-Key` or any supported auth header | `PUT /agent-config` only |
| DNS snapshot key | `DNS_READ_KEY` | `X-DNS-API-Key` | `GET /dns/zones` only |
| WAF stats key | `WAF_STATS_KEY` | `X-Waf-Stats-Key` | `POST /waf-stats` only |

- When no read key is configured, read routes return `401` unless
  `ALLOW_UNAUTHENTICATED=true` is set exactly.
- `PUT /agent-config` is checked before the generic read auth and requires
  `CONFIG_WRITE_KEY`; with the key unset or wrong it returns `403`. Read keys
  never authorize writes.
- Dedicated egress keys are compared in constant time and checked before the
  generic read check; an unset key disables the route with `401`.
- Unauthorized responses are `{"error":"unauthorized"}` with `401` and
  `WWW-Authenticate: Bearer realm="netgoat-stream-server"`.

`/` and `/health` are always public and expose only cached counts and service
state so load balancers and Compose healthchecks need no credentials.

### HTTP surface

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/`, `/health` | Public | Liveness, Mongo status, cached counts, feature flags |
| `GET` | `/domains` | Read key | Active routes, upstreams, WAF rules, zero-trust state, agent config, user snapshots, plugin plans, `cas_enabled` |
| `GET` | `/users` | Read key | Active, non-banned, password-backed control-plane users |
| `GET` | `/agent-config` | Read key | Current normalized agent runtime settings |
| `PUT` | `/agent-config` | Write key | Validate, clamp, and persist agent runtime settings |
| `GET` | `/dns/zones` | `DNS_READ_KEY` | Active DNS zones and records for the authoritative DNS service |
| `POST` | `/waf-stats` | `WAF_STATS_KEY` | Per-rule evaluation statistics from agents |

Unknown routes return `404`; wrong methods return `405`. All JSON responses
include `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.

`/health` reports fields such as `status`, `service`, `version`, `uptime`,
`mongo`, `domains_cached`, `rules_cached`, `users_cached`, `cas_enabled`,
`agent_config_cached`, `auth_required`, `config_write_enabled`,
`dns_read_enabled`, and `last_pulled`.

`GET /dns/zones` returns `503 {"error":"dns snapshot unavailable"}` when
MongoDB is disconnected instead of an empty zone list, so the DNS service keeps
serving its last valid snapshot. TTLs are clamped to 1–86400 (default 3600)
and priorities to 0–65535.

`POST /waf-stats` accepts `{"rules":[{"name":"...","avg_ns":123,"samples":4}]}`.
Rules beyond 256 entries are ignored, entries with zero samples are skipped,
and values are clamped to 0–1,000,000,000. It returns
`{"updated": n, "persisted": bool}`; invalid bodies return `400` and storage
failures return `503`.

`PUT /agent-config` accepts either the config object directly or
`{"agent_config": {...}}`, requires `application/json` (`415` otherwise), and
caps bodies at 64 KiB (`413`). The response is
`{"agent_config": {...}, "persisted": true|false}`; `persisted` is false when
MongoDB was unavailable.

### Snapshot behavior

- **Seed fallback.** On startup the seed file is parsed (max 10 MiB). If it is
  missing or invalid, the process logs and starts from an empty state.
- **MongoDB polling.** The server connects in the background, retries on
  `MONGO_RETRY_INTERVAL`, and rebuilds all cached bodies on each successful
  poll. If MongoDB becomes unavailable, the last in-memory snapshot stays
  active.
- **WAF rules.** Domain and subdomain rules carry a normalized `hosts` list so
  a route-scoped rule cannot become global; rules whose route no longer exists
  are omitted. Rules must be valid WAFL 1.0 boolean expressions with no named
  datasets. The stream server parses and type-checks each expression and
  publishes the original WAFL unchanged to agents. Legacy `wafscript` rules
  and edge-specific expression lowering are not supported. Database actions
  are limited to `ALLOW`, `BLOCK`, `LOG`, and `CHALLENGE`.
- **Full-replacement signals.** `users_configured`,
  `user_domains_configured`, and `plugins_configured` are explicit replacement
  flags sourced from the `Settings` collection. A true flag with an empty list
  clears the matching agent collection. User replacement also requires every
  active source user to have a `password_hash`, so dashboard-only users never
  wipe agent logins.
- **Plugin plans.** Installations are normalized and bounded: at most 64
  entries, identifiers up to 128 characters, API version, capabilities limited
  to `request.read`, `route.read`, `response.write`, config up to 16 KiB per
  installation and 256 KiB total. The stream server never downloads, verifies,
  or executes plugin code; agents verify the pinned SHA-256 digest and enforce
  their own runtime policy.

### Agent configuration shape

`normalizeAgentConfig` fills defaults and clamps every field:

| Section | Fields and ranges |
| --- | --- |
| `cache` | `enabled`, `ttl_seconds` 1–86400, `max_entries` 1–100000, `max_body_bytes` 1024–104857600 |
| `rate_limit` | `enabled`, `requests_per_minute` 1–1000000, `burst` 1–1000000, `key` (`ip`/`host`/`route`/`global`) |
| `request_queue` | `enabled`, `max_concurrent`, `max_queued`, `timeout_seconds` |
| `bandwidth` | `enabled`, `bytes_per_second`, `burst_bytes`, `key` |
| `abuse_detection` | `enabled` (default true), `window_seconds` 5–3600 (default 60), `threshold` 1–1000 (default 20), `block_seconds` 1–86400 (default 300), `max_block_seconds` 1–604800 (default 3600, coerced ≥ `block_seconds`), `repeat_offense_seconds` 60–604800 (default 1800), `max_tracked_clients` 1–1000000 (default 4096), `allowlist` (default `[]`) |
| `metrics` | `enabled`, `path` |
| `koda_waf`, `koda_2` | `enabled`, `threshold` |
| `dynamic_rules` | `enabled` only; rules stay local to the agent config |

`normalizeAbuseDetection` trims allowlist entries, canonicalizes IPv4/IPv6
addresses and CIDR prefixes, masks prefixes to their network, unmaps
IPv4-mapped IPv6 to IPv4 (dropping mapped prefixes shorter than `/96`), drops
empty, malformed, zoned, or out-of-range entries, removes duplicates, and
keeps at most 64 entries. The stream server publishes the normalized remainder;
the agent still validates every live snapshot before enabling its detector.

## Getting Started

### Requirements

- Bun 1.4.5 or newer
- Optional MongoDB (the server starts from seed data without it)

### Run locally

```bash
cp .env.example .env
bun install
bun run start      # or: bun run dev  (watch mode)
```

The server retries an unavailable MongoDB connection and does not need MongoDB
to start. Keep `seed-data.json`, `.env`, TLS private keys, and API keys out of
version control.

### Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `HOST` | `0.0.0.0` (Compose) | Listen hostname |
| `PORT` | `8787` | Listen port |
| `MONGODB_URI` | `mongodb://localhost:27017` | MongoDB connection string |
| `MONGODB_DB` | `netgoat` | Database name |
| `API_KEY` | empty | Read key (`X-API-Key`, `Authorization: Bearer`) |
| `DIAMOND_KEY` | empty | Second read key (`X-Diamond-Key`, `X-Zero-Trust-Key`) |
| `CONFIG_WRITE_KEY` | empty | Write key for `PUT /agent-config` |
| `DNS_READ_KEY` | empty | Dedicated key for `GET /dns/zones` |
| `WAF_STATS_KEY` | empty | Dedicated key for `POST /waf-stats` |
| `ALLOW_UNAUTHENTICATED` | `false` | Disables read auth only when exactly `"true"` |
| `SEED_FILE` | `./seed-data.json` | Startup fallback snapshot (max 10 MiB) |
| `LOG_LEVEL` | `info` | Log verbosity (`debug`, `info`, `warn`, `error`) |
| `POLL_INTERVAL` | `5000` | MongoDB poll interval in ms (250–3,600,000) |
| `MONGO_RETRY_INTERVAL` | `10000` | Retry interval in ms when disconnected (1,000–3,600,000) |

Compose mounts `./deploy/seed-data.json` read-only at `/app/seed-data.json`,
runs the container read-only with a 32 MiB `/tmp` tmpfs and a 256 MiB memory
limit, and publishes no ports by default.

### Seed data

`scripts/seed-mongo.ts` accepts the same top-level shape served to agents:

```json
{
  "domains": [],
  "waf_rules": [],
  "users": [],
  "users_configured": false,
  "user_domains_configured": false,
  "plugins": { "installations": [] },
  "plugins_configured": false,
  "zero_trust_enabled": false,
  "cas_enabled": false,
  "agent_config": {}
}
```

```bash
bun run scripts/seed-mongo.ts
# SEED_RESET=true clears only the replaceable domains and waf_rules collections
```

`SEED_RESET=true` never drops unrelated collections or deletes application user
records.

### Verification

```bash
bun run test
bun run typecheck
```

The suite covers snapshot filtering and upstream mapping, abuse-policy
normalization and IPv4/IPv6 allowlist canonicalization, seed conversion,
body-size and media-type enforcement, secret redaction, model indexes, session
expiry, invite lookup isolation, and DNS validation.

### Docker

The production image compiles the server and its models into a single binary on
Alpine, runs as UID `10001` on port `8787`, and health-checks `/health`.

```bash
docker build -f services/stream-server/Dockerfile -t netgoat-stream-server .
```

## Documentation

- [Stream server service guide](../../apps/docs/content/docs/services/stream-server.mdx)
- [Distributed agents guide](../../apps/docs/content/docs/deployment/distributed.mdx)
- [Environment template](.env.example) and [Dockerfile](Dockerfile)
- [MongoDB seed script](scripts/seed-mongo.ts)

## Roadmap

- Add snapshot refresh metrics and structured audit events for configuration
  changes.
- Explore configuration history and rollback for agent runtime settings.
- Expose structured WAFL redirect and rate-limit policy actions through the
  control plane and database schema.
- Broaden integration coverage around MongoDB outages and concurrent config
  updates.

## Contributing

Work on a branch, keep pull requests focused, and run `bun run test` and
`bun run typecheck` before requesting review. Never commit `.env`, seed data
containing real credentials, TLS private keys, or API keys. The project is
licensed under the [GNU Affero General Public License v3.0](LICENSE).
