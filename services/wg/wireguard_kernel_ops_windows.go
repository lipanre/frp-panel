//go:build windows

package wg

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	"golang.org/x/sys/windows"

	"github.com/VaalaCat/frp-panel/defs"
)

// SYSTEM and Built-in Administrators get full control; inheritance is
// protected so newly created tunnel conf files inherit only these ACEs.
const windowsWireGuardConfigDirSDDL = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

func newKernelPlatformOps() (kernelPlatformOps, error) {
	exe, err := findWireGuardExe()
	if err != nil {
		return nil, err
	}
	configDir, err := ensureWindowsWireGuardConfigDir()
	if err != nil {
		return nil, err
	}
	return &windowsKernelOps{exePath: exe, configDir: configDir}, nil
}

// findWireGuardExe 检测官方 WireGuard for Windows(spec §11:检测不到则报错引导)
func findWireGuardExe() (string, error) {
	if p, err := exec.LookPath("wireguard"); err == nil {
		return p, nil
	}
	def := filepath.Join(os.Getenv("ProgramFiles"), "WireGuard", "wireguard.exe")
	if _, err := os.Stat(def); err == nil {
		return def, nil
	}
	return "", errors.New("wireguard.exe not found: install the official WireGuard for Windows (https://www.wireguard.com/install/) to use the kernel backend")
}

type windowsKernelOps struct {
	exePath   string
	configDir string
}

func (o *windowsKernelOps) confPath(ifce *defs.WireGuardConfig) string {
	return filepath.Join(o.configDir, ifce.GetInterfaceName()+".conf")
}

// ensureWindowsWireGuardConfigDir returns a persistent directory for tunnel
// configs. WireGuard for Windows stores the config path in the tunnel service
// command line and re-reads the file whenever the service starts, so the file
// must outlive the /installtunnelservice invocation.
func ensureWindowsWireGuardConfigDir() (string, error) {
	base := strings.TrimSpace(os.Getenv("ProgramData"))
	if base == "" {
		base = os.TempDir()
	}
	dir := filepath.Join(base, "frpp-agent-v02", "wireguard")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create WireGuard config directory %s: %w", dir, err)
	}
	if err := restrictWindowsWireGuardConfigDir(dir); err != nil {
		return "", fmt.Errorf("restrict WireGuard config directory %s: %w", dir, err)
	}
	return dir, nil
}

func restrictWindowsWireGuardConfigDir(dir string) error {
	sd, err := windows.SecurityDescriptorFromString(windowsWireGuardConfigDirSDDL)
	if err != nil {
		return err
	}
	dirPtr, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	handle, err := windows.CreateFile(
		dirPtr,
		windows.READ_CONTROL|windows.WRITE_OWNER|windows.WRITE_DAC,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("config path is not a directory")
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("config directory is a reparse point")
	}
	return windows.SetKernelObjectSecurity(
		handle,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		sd,
	)
}

func (o *windowsKernelOps) createLink(ifce *defs.WireGuardConfig, log *logrus.Entry) error {
	conf, err := buildWindowsTunnelConf(ifce)
	if err != nil {
		return err
	}
	name := ifce.GetInterfaceName()
	// 幂等:同名服务残留时先卸载(忽略"不存在"错误)
	_ = exec.Command(o.exePath, "/uninstalltunnelservice", name).Run()

	path := o.confPath(ifce)
	// 删除旧文件以保证新文件继承受限目录的 DACL，同时避免把上一轮配置残留在新服务后面。
	_ = os.Remove(path)
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		return fmt.Errorf("write WireGuard tunnel conf %s: %w", path, err)
	}

	out, err := installWindowsTunnelService(o.exePath, path)
	if err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("installtunnelservice failed: %s: %w", strings.TrimSpace(string(out)), err)
	}
	// 不能删除 conf：隧道服务启动和重启时都会从服务命令行记录的路径重新读取它。
	// 文件位于仅允许 SYSTEM 和 Administrators 访问的目录中，并在 destroyLink 时清理。
	log.Infof("WireGuard tunnel conf persisted at %s", path)
	return nil
}

func installWindowsTunnelService(exePath, confPath string) ([]byte, error) {
	var (
		out []byte
		err error
	)
	for attempt := 0; attempt < 10; attempt++ {
		out, err = exec.Command(exePath, "/installtunnelservice", confPath).CombinedOutput()
		if err == nil {
			return out, nil
		}
		msg := strings.ToLower(string(out))
		if !strings.Contains(msg, "already installed and running") && !strings.Contains(msg, "marked for deletion") {
			return out, err
		}
		time.Sleep(300 * time.Millisecond)
	}
	return out, err
}

func (o *windowsKernelOps) destroyLink(ifce *defs.WireGuardConfig, log *logrus.Entry) {
	name := ifce.GetInterfaceName()
	if out, err := exec.Command(o.exePath, "/uninstalltunnelservice", name).CombinedOutput(); err != nil {
		log.WithError(err).Warnf("uninstalltunnelservice %s: %s", name, strings.TrimSpace(string(out)))
	}
	_ = os.Remove(o.confPath(ifce))
}

func (o *windowsKernelOps) postUp(ifce *defs.WireGuardConfig, log *logrus.Entry) (RelayCapability, error) {
	// Windows kernel 一期不做转发/中继(无 sysctl/iptables 等价实现)
	return RelayCapability{Reason: "windows: relay/forwarding not supported in phase 1"}, nil
}

func (o *windowsKernelOps) preDown(ifce *defs.WireGuardConfig, log *logrus.Entry) {}
