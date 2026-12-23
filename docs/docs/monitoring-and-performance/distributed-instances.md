---
title: Distributed instances
sidebar_label: Distributed instances
sidebar_position: 4
---



## Distributed Instances

Goma Gateway supports **Redis-based distributed rate limiting and caching**, enabling scalable deployments across multiple instances or nodes.

By connecting to a shared Redis backend, the Gateway synchronizes request throttling and cache states, ensuring consistent behavior in **high-availability** and **load-balanced** environments.

This makes Goma Gateway well-suited for modern **cloud-native**, **containerized**, or **multi-instance** deployments.

---

### Redis Integration

To enable distributed capabilities, configure the `redis` section in your `gateway` configuration. This is **optional**, but highly recommended when running multiple Gateway instances.

---

### Example Configuration

```yaml
version: 2
gateway:
  # Redis connection for distributed rate limiting and caching
  redis:
    addr: redis:6379         # Redis server address (host:port)
    password: password       # Optional password for Redis authentication
    db: 0                    # Redis database index (default is 0)
    flushOnStartup: false  # Whether to flush Redis DB on startup (use with caution, default: false)
    connectTimeout: 30s      # How long startup retries Redis before falling back to in-memory (default: 30s, "0" tries once)
    tls:                     # Optional: TLS is used only when all three are set
      clientCa: /path/to/ca.crt
      clientCert: /path/to/client.crt
      clientKey: /path/to/client.key
```

`addr` and `password` accept `${VAR}` environment references. The environment variables `GOMA_REDIS_ADDR`, `GOMA_REDIS_PASSWORD`, `GOMA_REDIS_DB`, and `GOMA_REDIS_CONNECT_TIMEOUT` take precedence over the configuration file.

---

### Features Enabled by Redis

* **Distributed Rate Limiting**: The [`rateLimit`](../middlewares/rate-limit.md) middleware throttles requests globally across instances.
* **Shared Caching**: The [`httpCache`](../middlewares/http-caching.md) middleware stores responses in Redis, shared between nodes.
* **Shared OIDC sessions**: The [`oidc`](../middlewares/oidc.md) middleware can keep sessions in Redis, so a login works on every instance.
* **Real-time visitors gauge**: `gateway_realtime_visitors_count` counts distinct visitors across all instances (see [Monitoring](./monitoring.md)).
* **Analytics**: The per-request [analytics event stream](./analytics.md) uses Redis as its transport.

---

### Notes

* At startup the gateway retries Redis with backoff for up to `connectTimeout` (default `30s`), so Redis starting at the same time as the gateway is picked up. If Redis is still unreachable after that, rate limiting, caching and the visitor gauge fall back to in-memory state local to each instance, and a warning is logged. The gateway keeps checking Redis every 10 seconds and moves them to Redis as soon as it answers, without a restart. Analytics starts anyway and begins sending once Redis is reachable.
* `gateway_redis_up` reports whether Redis answers (see [Monitoring](./monitoring.md)). Alert on it to catch an outage before rate limits or analytics drift.
* Redis must be reachable from all Gateway instances for consistent behavior.
* Redis Sentinel and Redis Cluster are not supported; `addr` points to a single Redis endpoint.

---

