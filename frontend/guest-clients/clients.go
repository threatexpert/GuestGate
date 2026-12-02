// Package guestclients renders the standalone file manager scripts for a guest.
package guestclients

import (
	_ "embed"
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

//go:generate pwsh -NoProfile -File ../../scripts/generate-guest-powershell.ps1

//go:embed guestgate-files.py
var pythonTemplate string

// Filename returns the attachment name for a client kind.
func Filename(kind string) (string, error) {
	switch kind {
	case "python":
		return "guestgate-files.py", nil
	case "powershell":
		return "guestgate-files.ps1", nil
	default:
		return "", errors.New("不支持的文件管理客户端类型")
	}
}

// Script renders fresh defaults for the pending connection. Restrict every
// substitution to a literal understood by both Python and PowerShell.
func Script(kind string, endpoint netip.AddrPort, token string) ([]byte, string, error) {
	if !endpoint.Addr().Is4() || endpoint.Port() == 0 {
		return nil, "", errors.New("文件管理连接地址无效")
	}
	if len(token) < 16 || len(token) > 128 || strings.ContainsFunc(token, func(c rune) bool {
		return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_')
	}) {
		return nil, "", errors.New("文件管理会话凭据无效")
	}
	name, err := Filename(kind)
	if err != nil {
		return nil, "", err
	}
	template := pythonTemplate
	gateway, port, credential := "DEFAULT_GATEWAY", "DEFAULT_PORT", "DEFAULT_TOKEN"
	if kind == "powershell" {
		template = powershellTemplate
		gateway, port, credential = "$defaultGateway", "$defaultPort", "$defaultToken"
	}
	for _, setting := range []struct{ variable, before, after string }{
		{gateway, "''", "'" + endpoint.Addr().String() + "'"},
		{port, "0", strconv.Itoa(int(endpoint.Port()))},
		{credential, "''", "'" + token + "'"},
	} {
		assignment := setting.variable + " = "
		if strings.Count(template, assignment+setting.before) != 1 {
			return nil, "", errors.New("文件管理脚本缺少默认连接配置")
		}
		template = strings.Replace(template, assignment+setting.before, assignment+setting.after, 1)
	}
	return []byte(template), name, nil
}
