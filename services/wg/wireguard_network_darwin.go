//go:build darwin
// +build darwin

package wg

import (
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"

	"github.com/sirupsen/logrus"
)

const darwinIfconfigPath = "/sbin/ifconfig"

// darwinCommandRunner is a test seam that keeps interface configuration tests
// independent from the host network state.
type darwinCommandRunner func(name string, args ...string) ([]byte, error)

func runDarwinCommand(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

// buildDarwinLinkCommands mirrors wg-quick's darwin implementation: assign the
// WireGuard address to the utun device, apply MTU, then bring it up.
func buildDarwinLinkCommands(ifaceName, localAddr string, mtu int) ([][]string, error) {
	if strings.TrimSpace(ifaceName) == "" {
		return nil, errors.New("interface name is empty")
	}
	prefix, err := netip.ParsePrefix(localAddr)
	if err != nil {
		return nil, fmt.Errorf("parse local addr %q: %w", localAddr, err)
	}

	addr := prefix.Addr()
	var addArgs []string
	if addr.Is4() {
		// macOS utun devices are point-to-point, so the destination address is
		// the local address itself (same convention as WireGuard's wg-quick).
		addArgs = []string{ifaceName, "inet", prefix.String(), addr.String(), "alias"}
	} else {
		addArgs = []string{ifaceName, "inet6", prefix.String(), "alias"}
	}

	commands := make([][]string, 0, 3)
	commands = append(commands, addArgs)
	if mtu > 0 {
		commands = append(commands, []string{ifaceName, "mtu", strconv.Itoa(mtu)})
	}
	commands = append(commands, []string{ifaceName, "up"})
	return commands, nil
}

func configureLinkAddress(ifaceName, localAddr string, mtu int, log *logrus.Entry) error {
	return configureLinkAddressWithRunner(ifaceName, localAddr, mtu, log, runDarwinCommand)
}

func configureLinkAddressWithRunner(ifaceName, localAddr string, mtu int, log *logrus.Entry, runner darwinCommandRunner) error {
	if log == nil {
		log = logrus.NewEntry(logrus.New())
	}
	log = log.WithField("op", "initNetwork")

	commands, err := buildDarwinLinkCommands(ifaceName, localAddr, mtu)
	if err != nil {
		return errors.Join(fmt.Errorf("prepare ifconfig for '%s'", ifaceName), err)
	}

	for i, args := range commands {
		out, err := runner(darwinIfconfigPath, args...)
		if err == nil {
			continue
		}
		output := strings.TrimSpace(string(out))
		if i == 0 && darwinAddressAlreadyExists(output) {
			log.Infof("IP %s already on '%s'.", localAddr, ifaceName)
			continue
		}

		command := strings.Join(args, " ")
		if output != "" {
			return errors.Join(fmt.Errorf("ifconfig %s failed: %s", command, output), err)
		}
		return errors.Join(fmt.Errorf("ifconfig %s failed", command), err)
	}

	log.Infof("Iface '%s' configured via ifconfig (addr %s, MTU %d).", ifaceName, localAddr, mtu)
	return nil
}

func darwinAddressAlreadyExists(output string) bool {
	output = strings.ToLower(output)
	return strings.Contains(output, "file exists") || strings.Contains(output, "already exists")
}

func teardownLink(ifaceName string, log *logrus.Entry) {
	teardownLinkWithRunner(ifaceName, log, runDarwinCommand)
}

func teardownLinkWithRunner(ifaceName string, log *logrus.Entry, runner darwinCommandRunner) {
	if log == nil {
		log = logrus.NewEntry(logrus.New())
	}
	log = log.WithField("op", "cleanupNetwork")

	out, err := runner(darwinIfconfigPath, ifaceName, "down")
	if err == nil {
		log.Debug("Cleanup network complete.")
		return
	}

	output := strings.TrimSpace(string(out))
	lower := strings.ToLower(output)
	if strings.Contains(lower, "does not exist") || strings.Contains(lower, "no such file") {
		log.Debugf("Interface '%s' already removed before teardown.", ifaceName)
		return
	}
	if output != "" {
		log.WithError(err).Warnf("Failed to bring down '%s' via ifconfig: %s", ifaceName, output)
		return
	}
	log.WithError(err).Warnf("Failed to bring down '%s' via ifconfig", ifaceName)
}
