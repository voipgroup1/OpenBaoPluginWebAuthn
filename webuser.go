package main

import (
	"encoding/base64"
	"encoding/hex"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// webAuthnUser 实现 go-webauthn 的 webauthn.User 接口。
//
// userHandle 语义：骨架/部署版统一使用 username 作为用户句柄（≤64 字节），
// 并在签发 Token 时绑定 OpenBao Identity Entity（Auth.EntityID）。
// 生产若切换为随机 userHandle，仅需改 WebAuthnID() 实现，不影响其他逻辑。
type webAuthnUser struct {
	id          []byte // userHandle（WebAuthnID）
	name        string // 登录名（WebAuthnName）
	displayName string
	creds       []webauthn.Credential
}

func (u *webAuthnUser) WebAuthnID() []byte                         { return u.id }
func (u *webAuthnUser) WebAuthnName() string                       { return u.name }
func (u *webAuthnUser) WebAuthnDisplayName() string                { return u.displayName }
func (u *webAuthnUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// newWebAuthnUser 由 username 构造用户适配器，并附带其（未吊销）凭据。
// 用于 begin/finish 两端；register 时凭据同时作为排除列表（防重复绑定）。
func newWebAuthnUser(username string, creds []*Credential) *webAuthnUser {
	u := &webAuthnUser{
		id:          []byte(username),
		name:        username,
		displayName: username,
	}
	for _, c := range creds {
		if c.Status == StatusRevoked {
			continue
		}
		if wc, err := toWebAuthnCredential(c); err == nil {
			u.creds = append(u.creds, *wc)
		}
	}
	return u
}

// toWebAuthnCredential 把我们存储的凭据转成 go-webauthn 需要的格式。
// 注意：PublicKey 按 go-webauthn 约定存 COSE 编码（注册时原样保存）。
func toWebAuthnCredential(c *Credential) (*webauthn.Credential, error) {
	id, err := base64.RawURLEncoding.DecodeString(c.CredentialID)
	if err != nil {
		return nil, err
	}
	var aaguid []byte
	if c.AAGUID != "" {
		aaguid, _ = hex.DecodeString(c.AAGUID)
	}
	return &webauthn.Credential{
		ID:        id,
		PublicKey: c.PublicKey, // COSE 编码
		Transport: transportStringsToProtocol(c.Transports),
		Authenticator: webauthn.Authenticator{
			AAGUID:    aaguid,
			SignCount: c.SignCount,
		},
	}, nil
}

// transportStringsToProtocol 转换 []string → []protocol.AuthenticatorTransport。
func transportStringsToProtocol(ts []string) []protocol.AuthenticatorTransport {
	if len(ts) == 0 {
		return nil
	}
	out := make([]protocol.AuthenticatorTransport, 0, len(ts))
	for _, t := range ts {
		out = append(out, protocol.AuthenticatorTransport(t))
	}
	return out
}

// transportProtocolToStrings 转换 []protocol.AuthenticatorTransport → []string。
func transportProtocolToStrings(ts []protocol.AuthenticatorTransport) []string {
	if len(ts) == 0 {
		return nil
	}
	out := make([]string, 0, len(ts))
	for _, t := range ts {
		out = append(out, string(t))
	}
	return out
}

// aaguidToHex 便于把 AAGUID 字节转可读十六进制字符串。
func aaguidToHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return hex.EncodeToString(b)
}
