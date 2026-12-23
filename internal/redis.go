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

package internal

import (
	"context"
	"fmt"
	"strings"
	"time"

	goutils "github.com/jkaninda/go-utils"
	"github.com/jkaninda/goma-gateway/internal/middlewares"
	"github.com/redis/go-redis/v9"
)

// Redis health watch tuning. Variables so tests can shorten them.
var (
	redisHealthInterval = 10 * time.Second
	redisPingTimeout    = 2 * time.Second
)

// redisLogger routes go-redis's internal logs through the gateway logger. They
// repeat what the gateway already reports at a higher level, so they go to debug.
type redisLogger struct{}

func (redisLogger) Printf(_ context.Context, format string, v ...any) {
	logger.Debug("redis: " + strings.TrimSpace(fmt.Sprintf(format, v...)))
}

func init() {
	redis.SetLogger(redisLogger{})
}

func (g *Goma) initRedis() {
	if goutils.Env("GOMA_REDIS_ADDR", g.gateway.Redis.Addr) == "" {
		return
	}
	logger.Info("Initializing Redis...")

	if err := g.gateway.Redis.InitRedis(); err != nil {
		logger.Error("Redis initialization failed", "error", err)
		logger.Warn("Falling back to in-memory rate limiting, caching and visitor tracking until restart")
		return
	}

	redisBased.Store(true)
	logger.Info("Redis successfully initialized")
}

func (g *Goma) closeRedis() {
	if middlewares.RedisClient != nil {
		if err := middlewares.RedisClient.Close(); err != nil {
			logger.Error("Error closing Redis", "error", err)
		}
	}
}

// watchRedis pings the configured Redis in the background, publishes
// gateway_redis_up, and, when Redis was unreachable at startup, switches rate
// limiting, caching and the visitor gauge to it as soon as it answers.
func (g *Goma) watchRedis() {
	client := middlewares.RedisClient
	if client == nil {
		return
	}
	prometheusMetrics.RegisterRedisUp()
	up := redisBased.Load()
	setRedisUp(up)
	go func() {
		t := time.NewTicker(redisHealthInterval)
		defer t.Stop()
		for {
			select {
			case <-g.ctx.Done():
				return
			case <-t.C:
			}
			ctx, cancel := context.WithTimeout(g.ctx, redisPingTimeout)
			err := client.Ping(ctx).Err()
			cancel()
			if g.ctx.Err() != nil {
				return
			}
			now := err == nil
			setRedisUp(now)
			switch {
			case now && !up:
				logger.Info("Redis is reachable again")
			case !now && up:
				logger.Error("Redis is unreachable", "error", err)
			}
			up = now
			if now && !redisBased.Load() {
				g.switchToRedis()
			}
		}
	}()
}

// switchToRedis moves the features that fell back to memory at startup over to
// Redis: the visitor gauge directly, rate limiting and caching by rebuilding
// the routes.
func (g *Goma) switchToRedis() {
	logger.Info("Switching rate limiting, caching and visitor tracking to Redis")
	redisBased.Store(true)
	if g.router == nil {
		return
	}
	g.router.UseRedisVisitorStore()
	if err := g.applyConfig(g.router); err != nil {
		logger.Error("Failed to rebuild routes with Redis; they switch at the next reload", "error", err)
	}
}

func setRedisUp(up bool) {
	if up {
		prometheusMetrics.GatewayRedisUp.Set(1)
	} else {
		prometheusMetrics.GatewayRedisUp.Set(0)
	}
}
