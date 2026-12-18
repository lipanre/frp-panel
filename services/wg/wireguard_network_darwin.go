//go:build darwin
// +build darwin

package wg

import (
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"sort"
	"strconv"
	"strings"

	"github.com/sirupsen/logrus"

	"github.com/VaalaCat/frp-panel/defs"
)

const (
	darwinIfconfigPath = "/sbin/ifconfig"
	darwinRoutePath    = "/sbin/route"
)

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

// syncPeerRoutes installs/removes OS routes for every peer AllowedIP. macOS
// utun devices created by wireguard-go only get a host route for the local
// address from `ifconfig`, so without these entries traffic to remote overlay
// addresses falls back to the physical default route.
func syncPeerRoutes(ifaceName string, peers []*defs.WireGuardPeerConfig, installed *map[string]string, log *logrus.Entry) error {
	return syncPeerRoutesWithRunner(ifaceName, peers, installed, log, runDarwinCommand)
}

func syncPeerRoutesWithRunner(ifaceName string, peers []*defs.WireGuardPeerConfig, installed *map[string]string, log *logrus.Entry, runner darwinCommandRunner) error {
	if log == nil {
		log = logrus.NewEntry(logrus.New())
	}
	log = log.WithField("op", "syncPeerRoutes")
	if installed == nil {
		return errors.New("installed route map is nil")
	}
	if *installed == nil {
		*installed = make(map[string]string)
	}

	desired := darwinPeerRouteDestinations(peers, log)
	var errs []error

	addDestinations := make([]string, 0, len(desired))
	for destination := range desired {
		if _, exists := (*installed)[destination]; exists {
			continue
		}
		addDestinations = append(addDestinations, destination)
	}
	sort.Strings(addDestinations)
	for _, destination := range addDestinations {
		family := desired[destination]
		args := []string{"-q", "-n", "add", "-" + family, destination, "-interface", ifaceName}
		out, err := runner(darwinRoutePath, args...)
		if err != nil {
			output := strings.TrimSpace(string(out))
			if darwinRouteAlreadyExists(output) && darwinRouteUsesInterface(runner, family, destination, ifaceName) {
				(*installed)[destination] = family
				log.Debugf("Route %s already uses '%s'.", destination, ifaceName)
				continue
			}
			if output != "" {
				errs = append(errs, errors.Join(fmt.Errorf("add route %s via '%s': %s", destination, ifaceName, output), err))
			} else {
				errs = append(errs, errors.Join(fmt.Errorf("add route %s via '%s'", destination, ifaceName), err))
			}
			continue
		}
		(*installed)[destination] = family
		log.Debugf("Route %s added via '%s'.", destination, ifaceName)
	}

	removeDestinations := make([]string, 0)
	for destination := range *installed {
		if _, keep := desired[destination]; keep {
			continue
		}
		removeDestinations = append(removeDestinations, destination)
	}
	sort.Strings(removeDestinations)
	for _, destination := range removeDestinations {
		family := (*installed)[destination]
		args := []string{"-q", "-n", "delete", "-" + family, destination}
		out, err := runner(darwinRoutePath, args...)
		if err != nil {
			output := strings.TrimSpace(string(out))
			if !darwinRouteAlreadyGone(output) {
				if output != "" {
					errs = append(errs, errors.Join(fmt.Errorf("delete route %s: %s", destination, output), err))
				} else {
					errs = append(errs, errors.Join(fmt.Errorf("delete route %s", destination), err))
				}
				continue
			}
		}
		delete(*installed, destination)
		log.Debugf("Route %s removed.", destination)
	}

	if err := errors.Join(errs...); err != nil {
		return err
	}
	log.Debugf("Peer routes synced on '%s' (%d destinations).", ifaceName, len(desired))
	return nil
}

func darwinPeerRouteDestinations(peers []*defs.WireGuardPeerConfig, log *logrus.Entry) map[string]string {
	if log == nil {
		log = logrus.NewEntry(logrus.New())
	}
	desired := make(map[string]string)
	for _, peer := range peers {
		if peer == nil {
			continue
		}
		for _, raw := range peer.GetAllowedIps() {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				continue
			}
			prefix, err := netip.ParsePrefix(trimmed)
			if err != nil {
				log.Warnf("skip invalid peer AllowedIPs entry %q: %v", raw, err)
				continue
			}
			prefix = prefix.Masked()
			if prefix.Bits() == 0 {
				// frp-panel only assigns overlay/advertised CIDRs, not a full-tunnel
				// default route. Installing 0/0 via utun without endpoint bypass
				// routes would blackhole WireGuard's own outer UDP traffic.
				log.Warnf("skip default peer route %s on macOS; full-tunnel routing is not supported", prefix.String())
				continue
			}
			family := "inet"
			if !prefix.Addr().Is4() {
				family = "inet6"
			}
			desired[prefix.String()] = family
		}
	}
	return desired
}

func darwinRouteAlreadyExists(output string) bool {
	output = strings.ToLower(output)
	return strings.Contains(output, "file exists") || strings.Contains(output, "already exists")
}

func darwinRouteAlreadyGone(output string) bool {
	output = strings.ToLower(output)
	return strings.Contains(output, "not in table") ||
		strings.Contains(output, "no such process") ||
		strings.Contains(output, "not found")
}

func darwinRouteUsesInterface(runner darwinCommandRunner, family, destination, ifaceName string) bool {
	out, err := runner(darwinRoutePath, "-n", "get", "-"+family, destination)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(line) == "interface: "+ifaceName {
			return true
		}
	}
	return false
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
