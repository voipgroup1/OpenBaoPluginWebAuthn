// OpenBaoPluginWebAuthn
// OpenBao 认证插件：基于 WebAuthn（FIDO2/Passkey）的指纹 / 人脸 / 掌纹等
// 生物特征识别登录。服务端“模态不可知”：生物特征由客户端（Android
// BiometricManager / iOS LAContext）完成，服务端只负责凭据与断言校验。
//
// 插件入口：作为外部插件由 OpenBao 通过 gRPC + AutoMTLS 拉起。
package main

import (
	"os"

	"github.com/hashicorp/go-hclog"
	"github.com/openbao/openbao/api/v2"
	"github.com/openbao/openbao/sdk/v2/plugin"
)

func main() {
	apiClientMeta := &api.PluginAPIClientMeta{}
	flags := apiClientMeta.FlagSet()
	flags.Parse(os.Args[1:])

	tlsConfig := apiClientMeta.GetTLSConfig()
	tlsProviderFunc := api.VaultPluginTLSProvider(tlsConfig)

	err := plugin.ServeMultiplex(&plugin.ServeOpts{
		BackendFactoryFunc: Factory,
		TLSProviderFunc:    tlsProviderFunc,
	})
	if err != nil {
		logger := hclog.New(&hclog.LoggerOptions{})
		logger.Error("plugin shutting down", "error", err)
		os.Exit(1)
	}
}
