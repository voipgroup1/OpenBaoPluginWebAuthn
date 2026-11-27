package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"math/big"
)

// COSE 算法 ID（RFC 8152）。
// 白名单默认包含 ES256/EdDSA/RS256/ES384/ES512/PS256；
// RS1（-65535，SHA-1）必须拒绝。
const (
	COSEAlgES256 = -7
	COSEAlgEdDSA = -8
	COSEAlgES384 = -35
	COSEAlgES512 = -36
	COSEAlgPS256 = -37
	COSEAlgRS256 = -257
	COSEAlgRS1   = -65535 // 禁止
)

// Verifier 校验 WebAuthn 断言签名。
// publicKey 为 DER 编码 SubjectPublicKeyInfo（SPKI）。
// 可扩展：新增算法 = 实现接口 + RegisterVerifier，不改流程代码。
type Verifier interface {
	Name() string
	Verify(publicKey []byte, data, signature []byte) error
}

// ---- 内置实现 ----

type esVerifier struct {
	hash crypto.Hash
	name string
}

func (v esVerifier) Name() string { return v.name }

func (v esVerifier) Verify(publicKey []byte, data, signature []byte) error {
	pub, err := parsePublicKey(publicKey)
	if err != nil {
		return err
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("%s: public key is not ECDSA", v.name)
	}
	h := v.hash.New()
	if _, err := h.Write(data); err != nil {
		return err
	}
	digest := h.Sum(nil)

	// WebAuthn 断言签名为 ASN.1 DER 编码的 (r, s)
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(signature, &sig); err != nil {
		return fmt.Errorf("%s: bad ECDSA signature encoding: %w", v.name, err)
	}
	if sig.R == nil || sig.S == nil {
		return fmt.Errorf("%s: bad ECDSA signature values", v.name)
	}
	if !ecdsa.Verify(ecPub, digest, sig.R, sig.S) {
		return fmt.Errorf("%s: signature verification failed", v.name)
	}
	return nil
}

type eddsaVerifier struct{}

func (eddsaVerifier) Name() string { return "EdDSA" }

func (eddsaVerifier) Verify(publicKey []byte, data, signature []byte) error {
	pub, err := parsePublicKey(publicKey)
	if err != nil {
		return err
	}
	edPub, ok := pub.(ed25519.PublicKey)
	if !ok {
		return fmt.Errorf("EdDSA: public key is not Ed25519")
	}
	if !ed25519.Verify(edPub, data, signature) {
		return fmt.Errorf("EdDSA: signature verification failed")
	}
	return nil
}

type rs256Verifier struct{}

func (rs256Verifier) Name() string { return "RS256" }

func (rs256Verifier) Verify(publicKey []byte, data, signature []byte) error {
	pub, err := parsePublicKey(publicKey)
	if err != nil {
		return err
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("RS256: public key is not RSA")
	}
	digest := sha256.Sum256(data)
	return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest[:], signature)
}

type ps256Verifier struct{}

func (ps256Verifier) Name() string { return "PS256" }

func (ps256Verifier) Verify(publicKey []byte, data, signature []byte) error {
	pub, err := parsePublicKey(publicKey)
	if err != nil {
		return err
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("PS256: public key is not RSA")
	}
	digest := sha256.Sum256(data)
	return rsa.VerifyPSS(rsaPub, crypto.SHA256, digest[:], signature, nil)
}

// parsePublicKey 解析 DER 编码的 SubjectPublicKeyInfo。
func parsePublicKey(spki []byte) (crypto.PublicKey, error) {
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}
	return pub, nil
}

// ---- 注册表与扩展点 ----

// defaultVerifiers 返回内置算法注册表（key = COSE alg）。
func defaultVerifiers() map[int64]Verifier {
	return map[int64]Verifier{
		COSEAlgES256: esVerifier{hash: crypto.SHA256, name: "ES256"},
		COSEAlgES384: esVerifier{hash: crypto.SHA384, name: "ES384"},
		COSEAlgES512: esVerifier{hash: crypto.SHA512, name: "ES512"},
		COSEAlgEdDSA: eddsaVerifier{},
		COSEAlgRS256: rs256Verifier{},
		COSEAlgPS256: ps256Verifier{},
	}
}

func cloneDefaultVerifiers() map[int64]Verifier {
	m := make(map[int64]Verifier, len(defaultVerifiers()))
	for k, v := range defaultVerifiers() {
		m[k] = v
	}
	return m
}

// RegisterVerifier 是算法扩展点。
// 例：新增国密 SM2（COSE -44）、后量子 ML-DSA/SLH-DSA：
//
//	RegisterVerifier(-44, sm2Verifier{})
//
// 注册后仍需在 config.allowed_algorithms 白名单中加入对应 alg 才生效。
func (b *backend) RegisterVerifier(alg int64, v Verifier) {
	b.verifiers[alg] = v
}

// verifySignature 按凭据记录的 alg 调用对应 Verifier。
func (b *backend) verifySignature(cred *Credential, data, signature []byte) error {
	v, ok := b.verifiers[cred.Alg]
	if !ok {
		return fmt.Errorf("no verifier registered for alg %d", cred.Alg)
	}
	return v.Verify(cred.PublicKey, data, signature)
}

// helper：供 ES512 使用（避免 sha512 未使用告警）。
var _ = sha512.Sum512
