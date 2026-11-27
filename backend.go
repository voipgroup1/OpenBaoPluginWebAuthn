package main

import (
	"context"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

const (
	// pluginVersion 自报语义版本，OpenBao 会在 catalog 注册时校验。
	pluginVersion = "v0.1.0"
)

// backend 是 WebAuthn 认证插件的后端实现。
// 内聚：认证端点 / 凭据生命周期 / challenge 配额 / 限流 / OTP 恢复。
type backend struct {
	*framework.Backend

	storage   Storage            // 持久化（骨架：logical.Storage；生产可换 Redis/DB）
	limiter   Limiter            // 限流中间件（内存/Redis token bucket）
	verifiers map[int64]Verifier // COSE 算法注册表（key=alg id；go-webauthn 未覆盖算法的扩展点）
	config    *Config            // 运行配置（rp/origins/algorithms/配额/OTP 网关）
	wa        *webauthn.WebAuthn // WebAuthn 协议层（attestation/clientDataJSON/验签由 go-webauthn 完成）
	logger    hclog.Logger
	now       func() time.Time // 时间源（便于测试注入）
}

// newBackend 构造后端并注册全部路径。
func newBackend(conf *logical.BackendConfig) *backend {
	logger := conf.Logger
	if logger == nil {
		logger = hclog.NewNullLogger()
	}

	b := &backend{
		storage:   newLogicalStorage(),
		limiter:   newMemoryTokenBucket(defaultLimiterConfig()),
		verifiers: cloneDefaultVerifiers(),
		config:    defaultConfig(),
		logger:    logger,
		now:       time.Now,
	}

	// WebAuthn 协议层：RPID/RPOrigins 未配置时为 nil，begin 端点会给出明确提示。
	if err := b.rebuildWebAuthn(); err != nil {
		logger.Warn("webauthn not initialized (rp_id/rp_origins missing?)", "error", err)
	}

	b.Backend = &framework.Backend{
		BackendType: logical.TypeCredential,
		Help:        backendHelp,
		AuthRenew:   b.pathAuthRenew,
		Paths: framework.PathAppend(
			b.pathsAuth(),        // register/* 、 login/*
			b.pathsCredentials(), // credentials 管理
			b.pathsOTP(),         // otp/send 、 otp/verify（休眠恢复）
			b.pathsConfig(),      // config 读写
		),
		PathsSpecial: &logical.Paths{
			Unauthenticated: []string{
				"register/begin",
				"register/finish",
				"login/begin",
				"login/finish",
				"otp/send",
				"otp/verify",
			},
		},
		RunningVersion: pluginVersion,
	}

	return b
}

// rebuildWebAuthn 依据当前配置重建 go-webauthn 协议层实例。
// RPID 或 RPOrigins 缺失时置 nil（begin 端点返回明确配置错误），不阻塞插件启动。
func (b *backend) rebuildWebAuthn() error {
	if b.config.RPID == "" || len(b.config.RPOrigins) == 0 {
		b.wa = nil
		return nil
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:                  b.config.RPID,
		RPDisplayName:         b.config.RPDisplayName,
		RPOrigins:             b.config.RPOrigins,
		AttestationPreference: protocol.PreferNoAttestation, // 不要求 attestation 陈述（隐私），但收到的 attestation 仍会验证
	})
	if err != nil {
		b.wa = nil
		return err
	}
	b.wa = wa
	return nil
}

// Factory 是 OpenBao 拉起插件时调用的入口。
func Factory(ctx context.Context, conf *logical.BackendConfig) (logical.Backend, error) {
	b := newBackend(conf)
	if err := b.Setup(ctx, conf); err != nil {
		return nil, err
	}
	return b, nil
}

// pathAuthRenew 处理已签发 Token 的续期（Auth 插件必需）。
func (b *backend) pathAuthRenew(ctx context.Context, req *logical.Request, d *framework.FieldData) (*logical.Response, error) {
	if req.Auth == nil {
		return nil, fmt.Errorf("request auth was nil")
	}
	// 续期策略：凭据仍存在且未吊销即可续；吊销后由策略/实体绑定控制。
	credID, _ := req.Auth.Metadata["credential_id"]
	if credID != "" {
		cred, err := b.storage.GetCredential(ctx, req, credID)
		if err != nil {
			return nil, err
		}
		if cred == nil || cred.Status == StatusRevoked {
			return nil, fmt.Errorf("credential is revoked or missing")
		}
	}
	req.Auth.Period = 24 * time.Hour
	return &logical.Response{Auth: req.Auth}, nil
}

const backendHelp = `
The WebAuthn auth method enables authentication using FIDO2 / Passkey
biometric credentials (fingerprint, face, palm, etc.).

Endpoints:
  register/begin   - start credential registration (unauthenticated)
  register/finish  - complete registration, store public key (unauthenticated)
  login/begin      - start login (unauthenticated)
  login/finish     - verify assertion and issue a token (unauthenticated)
  credentials/     - manage my credentials (authenticated)
  otp/send         - send one-time code for dormant-credential recovery (unauthenticated)
  otp/verify       - verify one-time code and wake a credential (unauthenticated)
  config           - read / update plugin configuration (authenticated, admin-only)
`
