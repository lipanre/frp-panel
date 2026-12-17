package wg

import (
	"fmt"
	"regexp"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/VaalaCat/frp-panel/defs"
)

var windowsTunnelNameAllowed = regexp.MustCompile(`^[a-zA-Z0-9_=+.-]{1,32}$`)

var windowsReservedTunnelNames = map[string]struct{}{
	"CON": {}, "PRN": {}, "AUX": {}, "NUL": {},
	"COM1": {}, "COM2": {}, "COM3": {}, "COM4": {}, "COM5": {}, "COM6": {}, "COM7": {}, "COM8": {}, "COM9": {},
	"LPT1": {}, "LPT2": {}, "LPT3": {}, "LPT4": {}, "LPT5": {}, "LPT6": {}, "LPT7": {}, "LPT8": {}, "LPT9": {},
}

// validateWindowsTunnelName mirrors the constraints enforced by WireGuard for
// Windows' conf.ServiceNameOfTunnel: the config file name becomes a Windows
// service name, so invalid characters or reserved device names must fail before
// invoking wireguard.exe.
func validateWindowsTunnelName(name string) error {
	if !windowsTunnelNameAllowed.MatchString(name) || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return fmt.Errorf("invalid Windows WireGuard tunnel name %q: expected 1-32 characters from [a-zA-Z0-9_=+.-] without a leading or trailing dot", name)
	}
	base := name
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	if _, reserved := windowsReservedTunnelNames[strings.ToUpper(base)]; reserved {
		return fmt.Errorf("invalid Windows WireGuard tunnel name %q: reserved Windows device name", name)
	}
	return nil
}

// buildWindowsTunnelConf 渲染 wireguard.exe /installtunnelservice 用的接口 conf。
// 只含 [Interface](地址/MTU/DNS 由 WireGuard for Windows 服务按 conf 应用);
// peers 不写入 conf,由 wgctrl 经命名管道动态管理(与 Linux 路径一致)。
func buildWindowsTunnelConf(ifce *defs.WireGuardConfig) (string, error) {
	if err := validateWindowsTunnelName(ifce.GetInterfaceName()); err != nil {
		return "", err
	}
	if _, err := wgtypes.ParseKey(ifce.GetPrivateKey()); err != nil {
		return "", fmt.Errorf("invalid private key: %w", err)
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", ifce.GetPrivateKey())
	fmt.Fprintf(&b, "Address = %s\n", ifce.GetLocalAddress())
	if p := ifce.GetListenPort(); p > 0 {
		fmt.Fprintf(&b, "ListenPort = %d\n", p)
	}
	if mtu := ifce.GetInterfaceMtu(); mtu > 0 {
		fmt.Fprintf(&b, "MTU = %d\n", mtu)
	}
	if dns := ifce.GetDnsServers(); len(dns) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(dns, ", "))
	}
	return b.String(), nil
}
