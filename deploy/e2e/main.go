// e2e 是 OpenBaoPluginWebAuthn 的端到端部署验证客户端。
//
// 它模拟一台真实 WebAuthn authenticator（生成 ECDSA P-256 密钥对、构造
// attestation / assertion 响应），通过 OpenBao HTTP API 完整走通：
//
//	register/begin → register/finish（attestation 验证 + 公钥查重 + 保存）
//	login/begin    → login/finish（断言验签 + counter 防克隆 + 签发 Token）
//
// 用法：
//
//	BAO_ADDR=http://127.0.0.1:18200 go run ./deploy/e2e -username alice -mount webauthn
//
// 环境变量：
//
//	BAO_ADDR    OpenBao API 地址（默认 http://127.0.0.1:18200）
//	RP_ORIGIN   RP origin（必须与 config 中 rp_origins 一致，默认 http://localhost:5173）
//	RP_ID       RP ID（默认从 config 读取；也可显式指定）
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
)

var (
	addr    = getenv("BAO_ADDR", "http://127.0.0.1:18200")
	origin  = getenv("RP_ORIGIN", "http://localhost:5173")
	rpID    = os.Getenv("RP_ID") // 空则从 register/begin 返回中读取
	mount   string
	user    string
	client  = &http.Client{}
	priv    *ecdsa.PrivateKey
	credID  []byte
	counter uint32
)

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// baoCall 调用 OpenBao HTTP API（已处理 /v1 前缀与 auth 挂载路径）。
func baoCall(method, path string, body interface{}, out interface{}) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, addr+"/v1"+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := os.Getenv("BAO_TOKEN"); tok != "" {
		req.Header.Set("X-Vault-Token", tok)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(raw))
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// newCOSEKey 构造 EC2 / ES256 / P-256 的 COSE_Key（CBOR）。
func newCOSEKey(x, y []byte) ([]byte, error) {
	key := map[int64]interface{}{
		1:  2,  // kty: EC2
		3:  -7, // alg: ES256
		-1: 1,  // crv: P-256
		-2: x,  // x
		-3: y,  // y
	}
	return webauthncbor.Marshal(key)
}

// makeAuthData 构造 authenticator data（注册：UP+AT，含 attested credential data）。
func makeAuthData(rpIDHash []byte, flags byte, credID, coseKey []byte) ([]byte, error) {
	buf := bytes.NewBuffer(nil)
	buf.Write(rpIDHash)
	buf.WriteByte(flags)
	var ctr [4]byte
	binary.BigEndian.PutUint32(ctr[:], counter)
	buf.Write(ctr[:])
	if flags&0x40 != 0 { // AT
		buf.Write(make([]byte, 16)) // AAGUID = 0
		var l [2]byte
		binary.BigEndian.PutUint16(l[:], uint16(len(credID)))
		buf.Write(l[:])
		buf.Write(credID)
		buf.Write(coseKey)
	}
	return buf.Bytes(), nil
}

// clientData 构造 clientDataJSON（type/challenge/origin）。
func clientData(typ, challenge string) []byte {
	cd := map[string]interface{}{
		"type":        typ,
		"challenge":   challenge,
		"origin":      origin,
		"crossOrigin": false,
	}
	b, _ := json.Marshal(cd)
	return b
}

func mustJSON(v interface{}) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

type wrapper struct {
	Data map[string]interface{} `json:"data"`
}

func main() {
	flag.StringVar(&mount, "mount", "webauthn", "auth mount path")
	flag.StringVar(&user, "username", "alice", "test username")
	flag.Parse()

	base := "/auth/" + mount
	fmt.Printf("== OpenBaoPluginWebAuthn E2E ==\n  addr=%s  mount=%s  user=%s  origin=%s\n\n", addr, base, user, origin)

	// ---------- 1. register/begin ----------
	var rb wrapper
	if err := baoCall("POST", base+"/register/begin", map[string]string{"username": user}, &rb); err != nil {
		fatal("register/begin: %v", err)
	}
	opts := rb.Data["options"].(map[string]interface{})["publicKey"].(map[string]interface{})
	challenge := opts["challenge"].(string)
	rp := opts["rp"].(map[string]interface{})
	rpID = rp["id"].(string)
	uid := opts["user"].(map[string]interface{})["id"].(string)
	fmt.Printf("[1] register/begin OK  challenge=%s…  rp.id=%s  user.id=%s\n", challenge[:8], rpID, uid)

	// 模拟 authenticator：生成密钥对 + 随机 credential id
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		fatal("keygen: %v", err)
	}
	priv = k
	credID = make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		fatal("credid: %v", err)
	}
	pub := elliptic.Marshal(elliptic.P256(), k.X, k.Y)
	coseKey, err := newCOSEKey(pub[1:33], pub[33:65])
	if err != nil {
		fatal("cose: %v", err)
	}

	// ---------- 2. register/finish ----------
	rpIDHash := sha256.Sum256([]byte(rpID))
	authData, err := makeAuthData(rpIDHash[:], 0x41, credID, coseKey)
	if err != nil {
		fatal("authdata: %v", err)
	}
	attObj := map[string]interface{}{
		"fmt":      "none",
		"attStmt":  map[string]interface{}{},
		"authData": authData,
	}
	attBytes, err := webauthncbor.Marshal(attObj)
	if err != nil {
		fatal("attobj: %v", err)
	}
	cd := clientData("webauthn.create", challenge)
	regResp := map[string]interface{}{
		"id":    b64(credID),
		"rawId": b64(credID),
		"type":  "public-key",
		"response": map[string]interface{}{
			"attestationObject": b64(attBytes),
			"clientDataJSON":    b64(cd),
		},
	}
	var rf wrapper
	if err := baoCall("POST", base+"/register/finish", map[string]string{"username": user, "response_json": mustJSON(regResp)}, &rf); err != nil {
		fatal("register/finish: %v", err)
	}
	fmt.Printf("[2] register/finish OK  status=%v  credential_id=%s…\n",
		rf.Data["status"], rf.Data["credential_id"].(string)[:12])

	// ---------- 3. login/begin ----------
	var lb wrapper
	if err := baoCall("POST", base+"/login/begin", map[string]string{"username": user}, &lb); err != nil {
		fatal("login/begin: %v", err)
	}
	loginOpts := lb.Data["options"].(map[string]interface{})["publicKey"].(map[string]interface{})
	loginChallenge := loginOpts["challenge"].(string)
	fmt.Printf("[3] login/begin OK  challenge=%s…  dormant_exists=%v\n", loginChallenge[:8], lb.Data["dormant_exists"])

	// ---------- 4. login/finish ----------
	counter = 1
	loginAuthData, err := makeAuthData(rpIDHash[:], 0x01, credID, nil)
	if err != nil {
		fatal("login authdata: %v", err)
	}
	loginCD := clientData("webauthn.get", loginChallenge)
	loginCDHash := sha256.Sum256(loginCD)
	signedData := append(append([]byte{}, loginAuthData...), loginCDHash[:]...)
	digest := sha256.Sum256(signedData)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		fatal("sign: %v", err)
	}
	assertion := map[string]interface{}{
		"id":    b64(credID),
		"rawId": b64(credID),
		"type":  "public-key",
		"response": map[string]interface{}{
			"authenticatorData": b64(loginAuthData),
			"clientDataJSON":    b64(loginCD),
			"signature":         b64(sig),
			"userHandle":        b64([]byte(user)),
		},
	}
	var lf struct {
		Auth struct {
			ClientToken string            `json:"client_token"`
			EntityID    string            `json:"entity_id"`
			Metadata    map[string]string `json:"metadata"`
		} `json:"auth"`
	}
	if err := baoCall("POST", base+"/login/finish", map[string]string{"username": user, "response_json": mustJSON(assertion)}, &lf); err != nil {
		fatal("login/finish: %v", err)
	}
	fmt.Printf("[4] login/finish OK  client_token=%s…  entity_id=%s  credential_id=%s…\n",
		lf.Auth.ClientToken[:8], lf.Auth.EntityID, lf.Auth.Metadata["credential_id"][:12])

	// ---------- 5. 用签发的 token 访问已登录端点（credentials/ LIST）----------
	os.Setenv("BAO_TOKEN", lf.Auth.ClientToken)
	if tf := os.Getenv("E2E_TOKEN_FILE"); tf != "" {
		_ = os.WriteFile(tf, []byte(lf.Auth.ClientToken), 0o600)
	}
	fmt.Printf("[4b] full token: %s\n", lf.Auth.ClientToken)
	// 诊断：token 对目标路径的实际能力（OpenBao ACL 生效情况，用 sys/capabilities-self）
	var cs struct {
		Data map[string]interface{} `json:"data"`
	}
	if err := baoCall("POST", "/sys/capabilities-self", map[string][]string{"paths": {base + "/credentials/", base + "/credentials"}}, &cs); err == nil {
		fmt.Printf("[5-d] capabilities-self %s => %v\n", base+"/credentials/", cs.Data)
	}
	var cl wrapper
	if err := baoCall("LIST", base+"/credentials/?username="+user, nil, &cl); err != nil {
		fatal("credentials/ (LIST): %v", err)
	}
	fmt.Printf("[5] credentials/ (LIST) OK  keys=%v\n", cl.Data["keys"])

	fmt.Printf("\n== E2E PASSED: 注册→登录→Token→已登录端点 全链路通过 ==\n")
}

func fatal(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, "E2E FAILED: "+format+"\n", args...)
	os.Exit(1)
}
