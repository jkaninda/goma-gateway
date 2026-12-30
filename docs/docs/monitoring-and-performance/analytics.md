---
title: Analytics
sidebar_label: Analytics
sidebar_position: 5
---

## Analytics (event stream)

Beyond Prometheus counters, Goma Gateway can emit a **per-request analytics event
stream** to Redis. Where `/metrics` gives you aggregate numbers, the stream
carries one compact, privacy-safe event per request — enough to build full
**HTTP traffic, performance and web-analytics** dashboards downstream.

[Miabi](https://github.com/miabi-io/miabi) consumes this stream to power its
**Workspace Analytics** (traffic by country, latency percentiles, unique
visitors, top pages, …). You can also consume it yourself with any Redis Streams
client.

### How it works

- On each proxied request Goma builds a small `AnalyticsEvent` and appends it to a
  **Redis Stream** (default `goma:analytics`) with a batched, pipelined `XADD`.
- Delivery is **non-blocking**: it never adds latency to the request path — a full
  in-memory buffer drops the event rather than waiting. An approximate `MAXLEN`
  cap bounds the stream so a lagging consumer can't grow Redis unbounded.
- Requires Redis to be configured (the transport). It reuses the same Redis the
  gateway already uses for caching / distributed rate limiting (see
  [Distributed Instances](./distributed-instances.md)). If analytics is enabled
  without Redis, the gateway logs a warning and leaves analytics off. If Redis is
  configured but not reachable yet when the gateway starts, analytics still
  starts: events are sent as soon as Redis comes up.
- Events still buffered at shutdown are written before the gateway exits.
- Write failures never affect requests. Each batch write gives up after 2 seconds. They are logged at most once a minute,
  recovery is logged once, and lost events are counted in
  `gateway_analytics_events_dropped_total` (see
  [Monitoring](./monitoring.md)).

> ⚠️ **Same Redis, same database.** The consumer must read from the exact Redis
> **and database index** Goma writes to. If nothing appears downstream, check that
> `GOMA_REDIS_DB` matches the consumer's Redis DB — a mismatch silently breaks the
> pipeline.

### Privacy

The stream is designed to carry **no PII**:

- The client **IP never leaves the gateway**. It is used only to (a) derive a
  **daily-salted visitor hash** (`vid`, from the IP and `User-Agent`) for counting
  unique visitors and (b) look up a **country** via GeoIP — then it is dropped.
  The daily salt is stored in Redis, so every instance produces the same `vid`
  for the same visitor on the same day.
- Only the **host** of the `Referer` is emitted, since a referer path or query
  can carry tokens.
- No cookies are set or required.

### Enabling it

Analytics is configured in `goma.yml` alongside the rest of the gateway:

```yaml
version: 2
gateway:
  redis:
    addr: redis:6379          # required — Redis is the transport
    password: "${REDIS_PASSWORD}"
  analytics:
    enabled: true             # off by default
    stream: goma:analytics    # Redis stream key
    sample: 1                 # 0..1; 1 = every request
    maxLen: 1000000           # approximate stream length cap
    gatewayId: ""             # stamped on each event, for multi-gateway installs
  geoip:
    database: /etc/goma/country.mmdb   # optional; see GeoIP below
    countryHeader: true                # optional; send X-Goma-Country to every upstream
```

`geoip` sits beside `analytics` rather than inside it because four features read
the same database: the `country` field on events, the
`gateway_requests_by_country_total` metric, the
[`geoBlock`](../middlewares/geo-block.md) middleware, and the `countryHeader`
sent to upstreams. It loads whether or not analytics is enabled.

Or entirely from the environment, which is equivalent:

```bash
GOMA_REDIS_ADDR=redis:6379           # required — Redis is the transport
GOMA_REDIS_PASSWORD=secret           # if Redis requires authentication
GOMA_REDIS_DB=0                      # must match the consumer's Redis DB
GOMA_ANALYTICS_ENABLED=true          # off by default
GOMA_ANALYTICS_STREAM=goma:analytics # Redis stream key
# Optional country enrichment (see GeoIP below):
GOMA_GEOIP_DB=/etc/goma/country.mmdb
GOMA_GEOIP_COUNTRY_HEADER=true
```

### Configuration

Each setting can come from the config file or the environment. **The environment
wins**, field by field — so a container can override what the file ships with,
and an existing `GOMA_ANALYTICS_*` deployment keeps working unchanged after
adding the `analytics:` block.

| `gateway.analytics` | Environment | Default | Description |
|---|---|---|---|
| `enabled` | `GOMA_ANALYTICS_ENABLED` | `false` | Emit the event stream. |
| `stream` | `GOMA_ANALYTICS_STREAM` | `goma:analytics` | Redis stream key events are appended to. |
| `sample` | `GOMA_ANALYTICS_SAMPLE` | `1` | Sampling rate `0..1`; e.g. `0.25` records ~25% of requests. Values `<= 0` or `>= 1` record every request. |
| `maxLen` | `GOMA_ANALYTICS_MAXLEN` | `1000000` | Approximate stream length cap (`XADD MAXLEN ~`). |
| `gatewayId` | `GOMA_GATEWAY_ID` | `""` | Identifier stamped on each event (`gw`); useful with multiple gateways. |

Alongside it, at `gateway` level:

| `gateway` | Environment | Default | Description |
|---|---|---|---|
| `geoip.database` | `GOMA_GEOIP_DB` | *(well-known paths)* | Path to the GeoIP `.mmdb` for the `country` field. |
| `geoip.reloadInterval` | `GOMA_GEOIP_RELOAD_INTERVAL` | `5m` | How often the database file is checked; a changed file is loaded without a restart. Minimum `1m`; `off` disables. |
| `geoip.countryHeader` | `GOMA_GEOIP_COUNTRY_HEADER` | `false` | Send the client's ISO country code to every upstream in `X-Goma-Country`. A client-sent copy is always stripped; the header is omitted when the country is unknown. |
| `redis.addr` | `GOMA_REDIS_ADDR` | — | Redis address (required for analytics). |
| `redis.db` | `GOMA_REDIS_DB` | `0` | Redis database index (must match the consumer). |
| `redis.connectTimeout` | `GOMA_REDIS_CONNECT_TIMEOUT` | `30s` | How long startup keeps retrying Redis before falling back to in-memory state. |

A malformed `GOMA_ANALYTICS_SAMPLE` or `GOMA_ANALYTICS_MAXLEN` is logged and
ignored, falling back to the configured value — a typo must not silently drop
your sampling rate or uncap the stream.

### Event schema

Each stream entry has a single field `e` whose value is the JSON below.

| Field | Type | Description |
|---|---|---|
| `ts` | int | Event time, unix milliseconds. |
| `gw` | string | Gateway id (`GOMA_GATEWAY_ID`). |
| `name` | string | Matched route name. |
| `host` | string | Request `Host`. |
| `method` | string | HTTP method. |
| `status` | int | Response status code. |
| `path` | string | Request path. |
| `path_template` | string | Matched route path pattern. Reserved; not populated by the current version. |
| `req_bytes` | int | Request body bytes received (from `Content-Length`). |
| `resp_bytes` | int | Response body bytes sent. |
| `duration_ms` | int | Total request duration. |
| `upstream_ms` | int | Upstream/backend duration (overhead = `duration_ms − upstream_ms`). |
| `vid` | string | Daily-salted visitor hash (**not** the IP). |
| `country` | string | ISO country code from GeoIP (empty when no database). |
| `ua` | string | Raw `User-Agent` (parsed into browser/OS/device downstream). |
| `referer_host` | string | Host of the `Referer`, if any. |
| `backend` | string | Endpoint the request was sent to when the route has several backends (weighted, round-robin or canary), so a canary's traffic and errors can be told from the stable release's. Omitted for a single backend. |

### GeoIP (country enrichment)

Save a country-level `.mmdb` database as **`/etc/goma/geoip/country.mmdb`** (or
`GeoLite2-Country.mmdb`, MaxMind's own file name) and Goma loads it with no
configuration. `/etc/goma/country.mmdb` is still recognized. `geoip.database` (or
`GOMA_GEOIP_DB`, which takes precedence) overrides the path. MaxMind, DB-IP and IP2Location all publish a suitable
database — any of them works, since all three expose a country ISO code.

An explicitly configured path is used **exactly as given**: Goma will not quietly
fall back to a well-known location, because enriching events from a database
nobody chose is worse than no country data at all.

#### Updating the database

Goma checks the file every 5 minutes (`geoip.reloadInterval`, `GOMA_GEOIP_RELOAD_INTERVAL`;
minimum `1m`, `off` disables) and loads a changed one **without a restart**. A file
added after startup is picked up the same way. The new database is read whole and
checked before it replaces the old one: a corrupt or half-copied file is logged and
ignored, and lookups keep using the previous database. A `POST` to the
[reload endpoint](../usermanual/gateway.md#on-demand-reload) checks the file immediately.

In a container, **mount the directory, not the file**:

```yaml
volumes:
  - ./geoip:/etc/goma/geoip:ro
```

A single-file bind mount stays attached to the original file, so an update that
writes a new file and renames it into place (`geoipupdate`, `mv`) never reaches the
container.

#### Which database is in use

With analytics enabled, Goma also writes the loaded database's own description to the Redis
key `<stream>:geoip` (`goma:analytics:geoip` by default), so a consumer can credit the right
source:

```json
{"type": "DBIP-Country-Lite", "built_at": 1764547200}
```

`built_at` is in Unix seconds. The key is refreshed every minute and expires after 10 minutes, so
it disappears when no database is loaded.

#### What it powers

It enriches the `country` field on events, the
`gateway_requests_by_country_total` metric, and powers the
[`geoBlock`](../middlewares/geo-block.md) middleware. Everything keeps working
without it — you just lose the country dimension.

Goma ships no database: the ones worth having carry licenses that bind whoever
uses or displays the data, which is a choice only you can make for your
deployment.
