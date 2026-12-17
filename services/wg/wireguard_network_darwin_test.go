//go:build darwin
// +build darwin

package wg

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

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
