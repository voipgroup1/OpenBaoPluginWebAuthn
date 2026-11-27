package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// pathsConfig 注册配置读写端点（已登录；写操作要求 root 权限，生产可用 ACL 策略细化）。
func (b *backend) pathsConfig() []*framework.Path {
	return []*framework.Path{
		{
			Pattern: "config/?$",
			Fields: map[string]*framework.FieldSchema{
				"rp_id":                  {Type: framework.TypeString, Description: "Relying Party ID（域名）"},
				"rp_display_name":        {Type: framework.TypeString},
				"rp_origins":             {Type: framework.TypeStringSlice, Description: "允许的 origin 列表（如 https://example.com）"},
				"allowed_algorithms":     {Type: framework.TypeCommaIntSlice, Description: "COSE 算法白名单"},
				"challenge_ttl":          {Type: framework.TypeDurationSecond},
				"challenge_max_per_user": {Type: framework.TypeInt},
				"challenge_max_total":    {Type: framework.TypeInt},
				"dormant_after":          {Type: framework.TypeDurationSecond, Description: "不活跃休眠阈值（默认 90 天）"},
				"otp_ttl":                {Type: framework.TypeDurationSecond},
				"otp_max_per_hour":       {Type: framework.TypeInt},
				"otp_max_attempts":       {Type: framework.TypeInt},
				"rate_limit_rps":         {Type: framework.TypeFloat},
				"rate_limit_burst":       {Type: framework.TypeInt},
				"rate_limit_storage":     {Type: framework.TypeString, Description: "memory | redis"},
				"redis_addr":             {Type: framework.TypeString},
				"redis_password":         {Type: framework.TypeString},
				"redis_db":               {Type: framework.TypeInt},
				"otp_send_mode":          {Type: framework.TypeString, Description: "log | smtp"},
				"smtp_host":              {Type: framework.TypeString},
				"smtp_port":              {Type: framework.TypeInt},
				"smtp_user":              {Type: framework.TypeString},
				"smtp_password":          {Type: framework.TypeString},
				"smtp_from":              {Type: framework.TypeString, Description: "发件人邮箱"},
				"token_policies":         {Type: framework.TypeStringSlice, Description: "登录成功时附加到 token 的策略（叠加 default）"},
			},
			Operations: map[logical.Operation]framework.OperationHandler{
				logical.ReadOperation:   &framework.PathOperation{Callback: b.pathConfigRead},
				logical.UpdateOperation: &framework.PathOperation{Callback: b.pathConfigUpdate},
			},
			HelpSynopsis:    "读取 / 更新插件配置",
			HelpDescription: "写操作要求 root 权限。修改限流/配额参数后自动重建限流器；修改 rp_id/rp_origins 后自动重建 WebAuthn 协议层。",
		},
	}
}

// requireAuthenticated 校验写配置的调用已认证。
// 细粒度权限由 OpenBao core 的 ACL 系统执行（config 不在 Unauthenticated 列表，
// 默认 deny；管理员需在策略中显式授权 auth/webauthn/config 的 read/update，
// root token 默认可访问）。ACL 策略示例见 README 部署文档。
func (b *backend) requireAuthenticated(req *logical.Request) error {
	if req.ClientToken == "" {
		return fmt.Errorf("authentication required")
	}
	return nil
}

// pathConfigRead：config (GET)
func (b *backend) pathConfigRead(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	c := b.config
	return &logical.Response{
		Data: map[string]interface{}{
			"rp_id":                  c.RPID,
			"rp_display_name":        c.RPDisplayName,
			"rp_origins":             c.RPOrigins,
			"allowed_algorithms":     c.AllowedAlgorithms,
			"challenge_ttl":          c.ChallengeTTL.String(),
			"challenge_max_per_user": c.ChallengeMaxPerUser,
			"challenge_max_total":    c.ChallengeMaxTotal,
			"dormant_after":          c.DormantAfter.String(),
			"otp_ttl":                c.OTPTTL.String(),
			"otp_max_per_hour":       c.OTPMaxPerHour,
			"otp_max_attempts":       c.OTPMaxAttempts,
			"rate_limit_rps":         c.RateLimitRPS,
			"rate_limit_burst":       c.RateLimitBurst,
			"rate_limit_storage":     c.RateLimitStorage,
			"redis_addr":             c.RedisAddr,
			"redis_db":               c.RedisDB,
			"otp_send_mode":          c.OTPSendMode,
			"smtp_host":              c.SMTPHost,
			"smtp_port":              c.SMTPPort,
			"smtp_from":              c.SMTPFrom,
			"smtp_user":              c.SMTPUser,
		},
	}, nil
}

// pathConfigUpdate：config (POST/PUT)，仅更新显式提供的字段。
func (b *backend) pathConfigUpdate(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	if err := b.requireAuthenticated(req); err != nil {
		return nil, err
	}
	c := b.config

	if v, ok := d.GetOk("rp_id"); ok {
		c.RPID = v.(string)
	}
	if v, ok := d.GetOk("rp_display_name"); ok {
		c.RPDisplayName = v.(string)
	}
	if v, ok := d.GetOk("rp_origins"); ok {
		c.RPOrigins = strSlice(v)
	}
	if v, ok := d.GetOk("allowed_algorithms"); ok {
		algs := intSlice(v)
		// 禁止把 RS1（-65535）加进白名单
		for _, a := range algs {
			if a == COSEAlgRS1 {
				return nil, fmt.Errorf("algorithm %d (RS1) is forbidden", COSEAlgRS1)
			}
		}
		c.AllowedAlgorithms = algs
	}
	if v, ok := d.GetOk("challenge_ttl"); ok {
		c.ChallengeTTL = time.Duration(v.(int)) * time.Second
	}
	if v, ok := d.GetOk("challenge_max_per_user"); ok {
		c.ChallengeMaxPerUser = v.(int)
	}
	if v, ok := d.GetOk("challenge_max_total"); ok {
		c.ChallengeMaxTotal = v.(int)
	}
	if v, ok := d.GetOk("dormant_after"); ok {
		c.DormantAfter = time.Duration(v.(int)) * time.Second
	}
	if v, ok := d.GetOk("otp_ttl"); ok {
		c.OTPTTL = time.Duration(v.(int)) * time.Second
	}
	if v, ok := d.GetOk("otp_max_per_hour"); ok {
		c.OTPMaxPerHour = v.(int)
	}
	if v, ok := d.GetOk("otp_max_attempts"); ok {
		c.OTPMaxAttempts = v.(int)
	}
	if v, ok := d.GetOk("rate_limit_rps"); ok {
		c.RateLimitRPS = v.(float64)
	}
	if v, ok := d.GetOk("rate_limit_burst"); ok {
		c.RateLimitBurst = v.(int)
	}
	if v, ok := d.GetOk("rate_limit_storage"); ok {
		c.RateLimitStorage = v.(string)
	}
	if v, ok := d.GetOk("redis_addr"); ok {
		c.RedisAddr = v.(string)
	}
	if v, ok := d.GetOk("redis_password"); ok {
		c.RedisPassword = v.(string)
	}
	if v, ok := d.GetOk("redis_db"); ok {
		c.RedisDB = v.(int)
	}
	if v, ok := d.GetOk("otp_send_mode"); ok {
		mode := v.(string)
		if mode != "log" && mode != "smtp" {
			return nil, fmt.Errorf("otp_send_mode must be log or smtp")
		}
		c.OTPSendMode = mode
	}
	if v, ok := d.GetOk("smtp_host"); ok {
		c.SMTPHost = v.(string)
	}
	if v, ok := d.GetOk("smtp_port"); ok {
		c.SMTPPort = v.(int)
	}
	if v, ok := d.GetOk("smtp_user"); ok {
		c.SMTPUser = v.(string)
	}
	if v, ok := d.GetOk("smtp_password"); ok {
		c.SMTPPassword = v.(string)
	}
	if v, ok := d.GetOk("smtp_from"); ok {
		c.SMTPFrom = v.(string)
	}
	if v, ok := d.GetOk("token_policies"); ok {
		c.TokenPolicies = strSlice(v)
	}

	// 限流参数变化 → 重建限流器
	limiter, err := c.buildLimiter()
	if err != nil {
		return nil, fmt.Errorf("failed to rebuild limiter: %w", err)
	}
	old := b.limiter
	b.limiter = limiter
	if old != nil {
		_ = old.Close()
	}

	// RP 参数变化 → 重建 WebAuthn 协议层
	if err := b.rebuildWebAuthn(); err != nil {
		return nil, fmt.Errorf("failed to rebuild webauthn: %w", err)
	}

	b.logger.Info("config updated", "rp_id", c.RPID, "rate_limit_storage", c.RateLimitStorage,
		"otp_send_mode", c.OTPSendMode)
	return b.pathConfigRead(ctx, req, d)
}

// intSlice 兼容 framework.TypeCommaIntSlice（返回 []int）等形态。
func intSlice(v interface{}) []int64 {
	if v == nil {
		return nil
	}
	if l, ok := v.([]int64); ok {
		return l
	}
	if l, ok := v.([]int); ok {
		out := make([]int64, 0, len(l))
		for _, n := range l {
			out = append(out, int64(n))
		}
		return out
	}
	if l, ok := v.([]interface{}); ok {
		out := make([]int64, 0, len(l))
		for _, e := range l {
			switch n := e.(type) {
			case int64:
				out = append(out, n)
			case int:
				out = append(out, int64(n))
			case float64:
				out = append(out, int64(n))
			}
		}
		return out
	}
	return nil
}

// base64Decode 解码 base64url 无填充字节串。
func base64Decode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

// strSlice 兼容 framework.TypeStringSlice（返回 []string）与 []interface{}。
func strSlice(v interface{}) []string {
	if v == nil {
		return nil
	}
	if l, ok := v.([]string); ok {
		return l
	}
	if l, ok := v.([]interface{}); ok {
		out := make([]string, 0, len(l))
		for _, e := range l {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
