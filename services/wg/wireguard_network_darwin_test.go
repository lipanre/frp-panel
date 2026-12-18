//go:build darwin
// +build darwin

package wg

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/VaalaCat/frp-panel/defs"
	"github.com/VaalaCat/frp-panel/pb"
)

func testDarwinPeer(allowedIPs ...string) *defs.WireGuardPeerConfig {
	return &defs.WireGuardPeerConfig{WireGuardPeerConfig: &pb.WireGuardPeerConfig{AllowedIps: allowedIPs}}
}

func TestBuildDarwinLinkCommandsIPv4(t *testing.T) {
	commands, err := buildDarwinLinkCommands("utun8", "10.10.1.2/24", 1420)
	if err != nil {
		t.Fatalf("buildDarwinLinkCommands: %v", err)
	}
	want := [][]string{
		{"utun8", "inet", "10.10.1.2/24", "10.10.1.2", "alias"},
		{"utun8", "mtu", "1420"},
		{"utun8", "up"},
	}
	if !reflect.DeepEqual(commands, want) {
		t.Fatalf("commands mismatch:\n got: %#v\nwant: %#v", commands, want)
	}
}

func TestBuildDarwinLinkCommandsIPv6WithoutMTU(t *testing.T) {
	commands, err := buildDarwinLinkCommands("utun7", "fd00::2/64", 0)
	if err != nil {
		t.Fatalf("buildDarwinLinkCommands: %v", err)
	}
	want := [][]string{
		{"utun7", "inet6", "fd00::2/64", "alias"},
		{"utun7", "up"},
	}
	if !reflect.DeepEqual(commands, want) {
		t.Fatalf("commands mismatch:\n got: %#v\nwant: %#v", commands, want)
	}
}

func TestBuildDarwinLinkCommandsRejectsInvalidAddress(t *testing.T) {
	if _, err := buildDarwinLinkCommands("utun8", "not-a-cidr", 1420); err == nil {
		t.Fatal("expected invalid address error")
	}
	if _, err := buildDarwinLinkCommands("", "10.10.1.2/24", 1420); err == nil {
		t.Fatal("expected empty interface error")
	}
}

func TestConfigureLinkAddressDarwinIgnoresExistingAddress(t *testing.T) {
	var calls [][]string
	runner := func(name string, args ...string) ([]byte, error) {
		if name != darwinIfconfigPath {
			t.Fatalf("unexpected executable %q", name)
		}
		calls = append(calls, append([]string(nil), args...))
		if len(calls) == 1 {
			return []byte("ifconfig: ioctl (SIOCAIFADDR): File exists"), errors.New("exit status 1")
		}
		return nil, nil
	}

	if err := configureLinkAddressWithRunner("utun8", "10.10.1.2/24", 1420, nil, runner); err != nil {
		t.Fatalf("configureLinkAddressWithRunner: %v", err)
	}
	want := [][]string{
		{"utun8", "inet", "10.10.1.2/24", "10.10.1.2", "alias"},
		{"utun8", "mtu", "1420"},
		{"utun8", "up"},
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("commands mismatch:\n got: %#v\nwant: %#v", calls, want)
	}
}

func TestConfigureLinkAddressDarwinReportsIfconfigFailure(t *testing.T) {
	runner := func(name string, args ...string) ([]byte, error) {
		return []byte("ifconfig: ioctl (SIOCAIFADDR): Permission denied"), errors.New("exit status 1")
	}
	err := configureLinkAddressWithRunner("utun8", "10.10.1.2/24", 1420, nil, runner)
	if err == nil {
		t.Fatal("expected ifconfig failure")
	}
	if !strings.Contains(err.Error(), "Permission denied") || !strings.Contains(err.Error(), "utun8 inet") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestTeardownLinkDarwinIgnoresMissingInterface(t *testing.T) {
	called := false
	runner := func(name string, args ...string) ([]byte, error) {
		called = true
		return []byte("ifconfig: interface utun8 does not exist"), errors.New("exit status 1")
	}
	teardownLinkWithRunner("utun8", nil, runner)
	if !called {
		t.Fatal("expected ifconfig down to be attempted")
	}
}

func TestSyncPeerRoutesDarwinAddsNormalizedRoutes(t *testing.T) {
	var calls [][]string
	runner := func(name string, args ...string) ([]byte, error) {
		if name != darwinRoutePath {
			t.Fatalf("unexpected executable %q", name)
		}
		calls = append(calls, append([]string(nil), args...))
		return nil, nil
	}
	peers := []*defs.WireGuardPeerConfig{
		testDarwinPeer("10.10.1.1/32", "10.10.2.5/24", "10.10.1.1/32", ""),
		testDarwinPeer("fd00::1/128"),
	}
	var installed map[string]string
	if err := syncPeerRoutesWithRunner("utun8", peers, &installed, nil, runner); err != nil {
		t.Fatalf("syncPeerRoutesWithRunner: %v", err)
	}
	wantCalls := [][]string{
		{"-q", "-n", "add", "-inet", "10.10.1.1/32", "-interface", "utun8"},
		{"-q", "-n", "add", "-inet", "10.10.2.0/24", "-interface", "utun8"},
		{"-q", "-n", "add", "-inet6", "fd00::1/128", "-interface", "utun8"},
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("route calls mismatch:\n got: %#v\nwant: %#v", calls, wantCalls)
	}
	wantInstalled := map[string]string{
		"10.10.1.1/32": "inet",
		"10.10.2.0/24": "inet",
		"fd00::1/128":  "inet6",
	}
	if !reflect.DeepEqual(installed, wantInstalled) {
		t.Fatalf("installed routes mismatch:\n got: %#v\nwant: %#v", installed, wantInstalled)
	}
}

func TestSyncPeerRoutesDarwinReconcilesRemovedRoutes(t *testing.T) {
	var calls [][]string
	runner := func(name string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string(nil), args...))
		return nil, nil
	}
	installed := map[string]string{
		"10.10.1.1/32": "inet",
		"10.10.9.9/32": "inet",
	}
	peers := []*defs.WireGuardPeerConfig{testDarwinPeer("10.10.1.1/32", "10.10.2.2/32")}
	if err := syncPeerRoutesWithRunner("utun8", peers, &installed, nil, runner); err != nil {
		t.Fatalf("syncPeerRoutesWithRunner: %v", err)
	}
	wantCalls := [][]string{
		{"-q", "-n", "add", "-inet", "10.10.2.2/32", "-interface", "utun8"},
		{"-q", "-n", "delete", "-inet", "10.10.9.9/32"},
	}
	if !reflect.DeepEqual(calls, wantCalls) {
		t.Fatalf("route calls mismatch:\n got: %#v\nwant: %#v", calls, wantCalls)
	}
	wantInstalled := map[string]string{
		"10.10.1.1/32": "inet",
		"10.10.2.2/32": "inet",
	}
	if !reflect.DeepEqual(installed, wantInstalled) {
		t.Fatalf("installed routes mismatch:\n got: %#v\nwant: %#v", installed, wantInstalled)
	}
}

func TestSyncPeerRoutesDarwinAcceptsExistingRouteOnSameInterface(t *testing.T) {
	runner := func(name string, args ...string) ([]byte, error) {
		if len(args) > 1 && args[1] == "get" {
			return []byte("route to: 10.10.1.1\ninterface: utun8\n"), nil
		}
		return []byte("route: writing to routing socket: File exists"), errors.New("exit status 1")
	}
	var installed map[string]string
	peers := []*defs.WireGuardPeerConfig{testDarwinPeer("10.10.1.1/32")}
	if err := syncPeerRoutesWithRunner("utun8", peers, &installed, nil, runner); err != nil {
		t.Fatalf("syncPeerRoutesWithRunner: %v", err)
	}
	if installed["10.10.1.1/32"] != "inet" {
		t.Fatalf("existing route was not tracked: %#v", installed)
	}
}

func TestSyncPeerRoutesDarwinRejectsExistingRouteOnOtherInterface(t *testing.T) {
	runner := func(name string, args ...string) ([]byte, error) {
		if len(args) > 1 && args[1] == "get" {
			return []byte("route to: 10.10.1.1\ninterface: en0\n"), nil
		}
		return []byte("route: writing to routing socket: File exists"), errors.New("exit status 1")
	}
	var installed map[string]string
	peers := []*defs.WireGuardPeerConfig{testDarwinPeer("10.10.1.1/32")}
	if err := syncPeerRoutesWithRunner("utun8", peers, &installed, nil, runner); err == nil {
		t.Fatal("expected conflict with route on another interface")
	}
}

func TestSyncPeerRoutesDarwinIgnoresAlreadyGoneRoute(t *testing.T) {
	runner := func(name string, args ...string) ([]byte, error) {
		return []byte("route: writing to routing socket: not in table"), errors.New("exit status 1")
	}
	installed := map[string]string{"10.10.9.9/32": "inet"}
	if err := syncPeerRoutesWithRunner("utun8", nil, &installed, nil, runner); err != nil {
		t.Fatalf("syncPeerRoutesWithRunner: %v", err)
	}
	if len(installed) != 0 {
		t.Fatalf("stale tracked route should be dropped: %#v", installed)
	}
}

func TestDarwinPeerRouteDestinationsSkipsDefaultAndInvalid(t *testing.T) {
	peers := []*defs.WireGuardPeerConfig{
		testDarwinPeer("0.0.0.0/0", "::/0", "not-a-cidr", "10.10.1.1/32"),
	}
	got := darwinPeerRouteDestinations(peers, nil)
	want := map[string]string{"10.10.1.1/32": "inet"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("destinations mismatch:\n got: %#v\nwant: %#v", got, want)
	}
}
