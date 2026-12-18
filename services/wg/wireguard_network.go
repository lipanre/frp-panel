//go:build !windows
// +build !windows

package wg

import (
	"errors"
	"fmt"
)

func (w *wireGuard) initNetwork() error {
	ifaceName := w.ifce.GetInterfaceName()
	if err := configureLinkAddress(ifaceName, w.ifce.GetLocalAddress(), int(w.ifce.GetInterfaceMtu()), w.svcLogger); err != nil {
		return err
	}
	if err := w.syncSystemPeerRoutesLocked(); err != nil {
		return errors.Join(fmt.Errorf("sync peer routes for '%s'", ifaceName), err)
	}
	return nil
}

func (w *wireGuard) cleanupNetwork() {
	log := w.svcLogger.WithField("op", "cleanupNetwork")
	if w.useGvisorNet {
		log.Info("skip network cleanup for gvisor netstack")
		return
	}
	if err := syncPeerRoutes(w.ifce.GetInterfaceName(), nil, &w.systemPeerRoutes, w.svcLogger); err != nil {
		log.WithError(err).Warn("cleanup peer routes failed")
	}
	teardownLink(w.ifce.GetInterfaceName(), w.svcLogger)
}

// syncSystemPeerRoutesLocked reconciles OS routes for the current peer
// AllowedIPs. The Linux backend relies on netlink's interface route; the
// Darwin backend needs explicit `route add` entries for every peer prefix.
// Caller must hold w.Lock().
func (w *wireGuard) syncSystemPeerRoutesLocked() error {
	if w == nil || w.ifce == nil {
		return nil
	}
	return syncPeerRoutes(w.ifce.GetInterfaceName(), w.ifce.GetParsedPeers(), &w.systemPeerRoutes, w.svcLogger)
}
