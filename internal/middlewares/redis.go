/*
 * Copyright 2024 Jonas Kaninda
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

package middlewares

import (
	"context"
	"crypto/tls"
	"fmt"
	"github.com/go-redis/redis_rate/v10"
	goutils "github.com/jkaninda/go-utils"
	"github.com/redis/go-redis/v9"
	"time"
)

type Redis struct {
	// Addr redis hostname and port number :
	Addr           string `yaml:"addr"`
	Password       string `yaml:"password"`
	DB             int    `yaml:"db"`             // Redis database number (0–15)
	FlushOnStartup bool   `yaml:"flushOnStartup"` // FlushOnStartup indicates whether to flush the Redis database on startup
	// ConnectTimeout is how long startup keeps retrying to reach Redis before
	// falling back to in-memory state, as a duration (default: 30s; "0" tries
	// once). Covers Redis starting at the same time as the gateway.
	// Env: GOMA_REDIS_CONNECT_TIMEOUT
	ConnectTimeout string `yaml:"connectTimeout,omitempty"`
	// TLS contains optional TLS configuration settings for Redis.
	TLS RedisTLS `yaml:"tls,omitempty"`
}

// RedisTLS defines the TLS configuration for Redis connections.
type RedisTLS struct {
	ClientCA   string `yaml:"clientCa,omitempty"`
	ClientCert string `yaml:"clientCert,omitempty"`
	ClientKey  string `yaml:"clientKey,omitempty"`
}

func (r *Redis) InitRedis() error {
	ctx := context.Background()
	var (
		tlsConfig *tls.Config
		err       error
	)

	// Prepare TLS config if provided
	if r.TLS.ClientCA != "" && r.TLS.ClientCert != "" && r.TLS.ClientKey != "" {
		tlsConfig, err = goutils.LoadTLSConfig(r.TLS.ClientCert, r.TLS.ClientKey, r.TLS.ClientCA, true)
		if err != nil {
			logger.Error("Failed to load Redis TLS configuration", "error", err)
			return fmt.Errorf("failed to load Redis TLS config: %w", err)
		}
		logger.Debug("Redis TLS configuration applied")
	}
	// Create Redis client
	RedisClient = redis.NewClient(&redis.Options{
		Addr:      goutils.Env("GOMA_REDIS_ADDR", goutils.ReplaceEnvVars(r.Addr)),
		Password:  goutils.Env("GOMA_REDIS_PASSWORD", goutils.ReplaceEnvVars(r.Password)),
		DB:        goutils.EnvInt("GOMA_REDIS_DB", r.DB),
		TLSConfig: tlsConfig,
		// Honor per-call context deadlines (health pings, analytics writes).
		ContextTimeoutEnabled: true,
	})

	// The limiter only wraps the client, so it is ready for a Redis that comes up later.
	limiter = redis_rate.NewLimiter(RedisClient)

	// Test connection, retrying while Redis may still be starting up
	if err = pingWithRetry(ctx, RedisClient, r.connectTimeout()); err != nil {
		logger.Error("Failed to connect to Redis", "error", err)
		return fmt.Errorf("failed to connect to redis: %w", err)
	}

	logger.Info("Successfully initialized Redis client")

	// Optionally flush DB
	if r.FlushOnStartup {
		if err = RedisClient.FlushDB(ctx).Err(); err != nil {
			logger.Error("Error flushing Redis database", "error", err)
			return fmt.Errorf("failed to flush redis database: %w", err)
		}
		logger.Info("Redis database flushed successfully")
	}

	return nil
}

// Startup retry tuning. Variables so tests can shorten them.
var (
	defaultRedisConnectTimeout = 30 * time.Second
	redisRetryInitialBackoff   = 250 * time.Millisecond
	redisRetryMaxBackoff       = 5 * time.Second
)

// connectTimeout resolves how long startup retries Redis: GOMA_REDIS_CONNECT_TIMEOUT
// first, then redis.connectTimeout, then the default. An invalid value warns and
// uses the default; a zero or negative one means a single attempt.
func (r *Redis) connectTimeout() time.Duration {
	raw := goutils.Env("GOMA_REDIS_CONNECT_TIMEOUT", r.ConnectTimeout)
	if raw == "" {
		return defaultRedisConnectTimeout
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		logger.Warn("Invalid Redis connectTimeout, using the default", "value", raw, "default", defaultRedisConnectTimeout)
		return defaultRedisConnectTimeout
	}
	return d
}

// pingWithRetry pings Redis until it answers or timeout elapses, backing off
// exponentially between attempts. It returns the last error on timeout.
func pingWithRetry(ctx context.Context, client *redis.Client, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	backoff := redisRetryInitialBackoff
	for attempt := 1; ; attempt++ {
		err := client.Ping(ctx).Err()
		if err == nil {
			if attempt > 1 {
				logger.Info("Redis is reachable", "attempts", attempt)
			}
			return nil
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return err
		}
		wait := min(backoff, remaining)
		logger.Warn("Redis not reachable yet, retrying", "error", err, "attempt", attempt, "retryIn", wait)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		backoff = min(backoff*2, redisRetryMaxBackoff)
	}
}
