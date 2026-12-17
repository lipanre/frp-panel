//go:build !linux && !darwin && !windows
// +build !linux,!darwin,!windows

package wg

import (
	"errors"

	"github.com/sirupsen/logrus"
)

func configureLinkAddress(ifaceName, localAddr string, mtu int, log *logrus.Entry) error {
	return errors.New("system TUN network configuration is not supported on this platform; enable the userspace netstack or run on Linux/macOS")
}

func teardownLink(ifaceName string, log *logrus.Entry) {}
