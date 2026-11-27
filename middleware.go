package main

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/openbao/openbao/sdk/v2/logical"
	"github.com/redis/go-redis/v9"
)

// Limiter 是限流中间件接口。
// 键控维度：IP + 用户 + 路径（见 rateLimitKey）。
type Limiter interface {
	// Allow 返回该 key 是否放行；false 表示超限（应返回 429）。
	Allow(key string) bool
	Close() error
}

type limiterConfig struct {
	RPS   float64 // 每秒补充令牌数
	Burst int     // 桶容量（最大突发）
}

func defaultLimiterConfig() limiterConfig {
	return limiterConfig{RPS: defaultRateLimitRPS, Burst: defaultRateLimitBurst}
}

// rateLimitKey 组装限流键：IP + 用户 + 路径。
func (b *backend) rateLimitKey(req *logical.Request, username string) string {
	ip := "unknown"
	if req.Connection != nil && req.Connection.RemoteAddr != "" {
		ip = req.Connection.RemoteAddr
	}
	return fmt.Sprintf("rl:%s:%s:%s", ip, username, req.Path)
}

// enforceRateLimit 对请求执行限流；超限返回 429（CodedError），放行返回 nil。
func (b *backend) enforceRateLimit(req *logical.Request, username string) error {
	if b.limiter == nil {
		return nil
	}
	if !b.limiter.Allow(b.rateLimitKey(req, username)) {
		b.logger.Warn("rate limit exceeded", "path", req.Path, "username", username)
		return logical.CodedError(429, "too many requests")
	}
	return nil
}

// ---------------- 内存实现（默认，零依赖） ----------------

type memoryTokenBucket struct {
	mu      sync.Mutex
	buckets map[string]*bucketState
	cfg     limiterConfig
}

type bucketState struct {
	tokens   float64
	lastFill time.Time
}

func newMemoryTokenBucket(cfg limiterConfig) Limiter {
	return &memoryTokenBucket{
		buckets: make(map[string]*bucketState),
		cfg:     cfg,
	}
}

// Allow 实现基于时间的令牌补充（lazy refill）。
func (t *memoryTokenBucket) Allow(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := time.Now()
	st, ok := t.buckets[key]
	if !ok {
		st = &bucketState{tokens: float64(t.cfg.Burst), lastFill: now}
		t.buckets[key] = st
	}
	// 按流逝时间补充令牌，不超过桶容量
	elapsed := now.Sub(st.lastFill).Seconds()
	refill := elapsed * t.cfg.RPS
	if refill > 0 {
		st.tokens = minFloat(float64(t.cfg.Burst), st.tokens+refill)
		st.lastFill = now
	}
	if st.tokens >= 1 {
		st.tokens--
		return true
	}
	return false
}

func (t *memoryTokenBucket) Close() error { return nil }

func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

// ---------------- Redis 实现（分布式，多实例共用） ----------------

type redisTokenBucketConfig struct {
	Addr     string
	Password string
	DB       int
	RPS      float64
	Burst    int
}

type redisTokenBucket struct {
	client *redis.Client
	cfg    redisTokenBucketConfig
}

func newRedisTokenBucket(cfg redisTokenBucketConfig) (Limiter, error) {
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:6379"
	}
	client := redis.NewClient(&redis.Options{
		Addr:     cfg.Addr,
		Password: cfg.Password,
		DB:       cfg.DB,
	})
	if err := client.Ping(context.Background()).Err(); err != nil {
		return nil, fmt.Errorf("redis ping failed: %w", err)
	}
	return &redisTokenBucket{client: client, cfg: cfg}, nil
}

// tokenBucketScript 是 Redis 原子令牌桶脚本（KEYS[1]=key, ARGV[1]=rate, ARGV[2]=burst, ARGV[3]=now, ARGV[4]=ttl）。
// 返回 1 表示放行，0 表示超限。
const tokenBucketScript = `
local key = KEYS[1]
local rate = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local tokens_key = key .. ":tokens"
local ts_key = key .. ":ts"

local tokens = tonumber(redis.call("GET", tokens_key))
local last = tonumber(redis.call("GET", ts_key))
if tokens == nil then tokens = burst end
if last == nil then last = now end

local elapsed = math.max(0, now - last)
tokens = math.min(burst, tokens + elapsed * rate)

if tokens >= 1 then
  tokens = tokens - 1
  redis.call("SET", tokens_key, tokens, "EX", ttl)
  redis.call("SET", ts_key, now, "EX", ttl)
  return 1
else
  redis.call("SET", tokens_key, tokens, "EX", ttl)
  redis.call("SET", ts_key, now, "EX", ttl)
  return 0
end
`

// Allow 通过 LUA 脚本原子执行令牌桶（毫秒时间戳）。
func (r *redisTokenBucket) Allow(key string) bool {
	now := time.Now().UnixMilli()
	ttl := int64(60 * 2) // 键 2 分钟无访问自动过期（按 burst 窗口足够）
	res, err := r.client.Eval(context.Background(), tokenBucketScript,
		[]string{key}, r.cfg.RPS, r.cfg.Burst, now, ttl).Result()
	if err != nil {
		// 限流后端故障时“放行”并依赖审计告警（fail-open 策略可配置）
		return true
	}
	return res.(int64) == 1
}

func (r *redisTokenBucket) Close() error {
	return r.client.Close()
}
