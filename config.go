package main

import (
	"time"
)

// 默认值（与流程图/安全设计一致）
const (
	defaultChallengeTTL        = 5 * time.Minute     // challenge 有效期
	defaultChallengeMaxPerUser = 10                  // 每用户未消费 challenge 上限（防存储耗尽）
	defaultChallengeMaxTotal   = 1000                // 全局未消费 challenge 上限（防 DoS）
	defaultDormantAfter        = 90 * 24 * time.Hour // 90 天不活跃 → 休眠
	defaultOTPTTL              = 5 * time.Minute     // 验证码有效期
	defaultOTPMaxPerHour       = 5                   // 每用户每小时验证码发送上限（防轰炸）
	defaultOTPMaxAttempts      = 5                   // 验证码最大尝试次数
	defaultRateLimitRPS        = 10.0                // token bucket 每秒补充速率
	defaultRateLimitBurst      = 20                  // token bucket 桶容量（突发）
	defaultRateLimitStorage    = "memory"            // memory | redis
	defaultOTPSendMode         = "log"               // log | smtp（log 模式仅记录，不真实发送）
	defaultSMTPPort            = 587
)

// Config 是插件运行配置。
// 所有安全参数都可经 config 端点动态调整（写操作要求 root 权限）。
type Config struct {
	RPID                string        `json:"rp_id"`
	RPDisplayName       string        `json:"rp_display_name"`
	RPOrigins           []string      `json:"rp_origins"`
	AllowedAlgorithms   []int64       `json:"allowed_algorithms"` // COSE 算法白名单，默认 ES256/EdDSA/RS256 等
	ChallengeTTL        time.Duration `json:"challenge_ttl"`
	ChallengeMaxPerUser int           `json:"challenge_max_per_user"`
	ChallengeMaxTotal   int           `json:"challenge_max_total"`
	DormantAfter        time.Duration `json:"dormant_after"`
	OTPTTL              time.Duration `json:"otp_ttl"`
	OTPMaxPerHour       int           `json:"otp_max_per_hour"`
	OTPMaxAttempts      int           `json:"otp_max_attempts"`
	RateLimitRPS        float64       `json:"rate_limit_rps"`
	RateLimitBurst      int           `json:"rate_limit_burst"`
	RateLimitStorage    string        `json:"rate_limit_storage"` // memory | redis
	RedisAddr           string        `json:"redis_addr,omitempty"`
	RedisPassword       string        `json:"redis_password,omitempty"`
	RedisDB             int           `json:"redis_db,omitempty"`
	// OTP 发送通道
	OTPSendMode  string `json:"otp_send_mode"` // log | smtp
	SMTPHost     string `json:"smtp_host,omitempty"`
	SMTPPort     int    `json:"smtp_port,omitempty"`
	SMTPUser     string `json:"smtp_user,omitempty"`
	SMTPPassword string `json:"smtp_password,omitempty"`
	SMTPFrom     string `json:"smtp_from,omitempty"` // 发件人地址
	// TokenPolicies 登录成功时附加到签发 token 的策略（叠加在 default 之上）。
	// 生产用它授权用户访问"自己的凭据管理"等路径；配置写操作需 root。
	TokenPolicies []string `json:"token_policies,omitempty"`
}

// defaultConfig 返回带安全默认值的配置。
func defaultConfig() *Config {
	return &Config{
		RPID:                "",
		RPDisplayName:       "OpenBao WebAuthn",
		RPOrigins:           []string{},
		AllowedAlgorithms:   []int64{COSEAlgES256, COSEAlgEdDSA, COSEAlgRS256, COSEAlgES384, COSEAlgES512, COSEAlgPS256},
		ChallengeTTL:        defaultChallengeTTL,
		ChallengeMaxPerUser: defaultChallengeMaxPerUser,
		ChallengeMaxTotal:   defaultChallengeMaxTotal,
		DormantAfter:        defaultDormantAfter,
		OTPTTL:              defaultOTPTTL,
		OTPMaxPerHour:       defaultOTPMaxPerHour,
		OTPMaxAttempts:      defaultOTPMaxAttempts,
		RateLimitRPS:        defaultRateLimitRPS,
		RateLimitBurst:      defaultRateLimitBurst,
		RateLimitStorage:    defaultRateLimitStorage,
		OTPSendMode:         defaultOTPSendMode,
		SMTPPort:            defaultSMTPPort,
	}
}

// allowedAlg 判断 COSE alg 是否在白名单内。
func (c *Config) allowedAlg(alg int64) bool {
	for _, a := range c.AllowedAlgorithms {
		if a == alg {
			return true
		}
	}
	return false
}

// buildLimiter 依据配置创建限流器（内存或 Redis）。
func (c *Config) buildLimiter() (Limiter, error) {
	if c.RateLimitStorage == "redis" {
		return newRedisTokenBucket(redisTokenBucketConfig{
			Addr:     c.RedisAddr,
			Password: c.RedisPassword,
			DB:       c.RedisDB,
			RPS:      c.RateLimitRPS,
			Burst:    c.RateLimitBurst,
		})
	}
	return newMemoryTokenBucket(limiterConfig{
		RPS:   c.RateLimitRPS,
		Burst: c.RateLimitBurst,
	}), nil
}
