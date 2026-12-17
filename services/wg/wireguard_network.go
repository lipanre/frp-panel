//go:build !windows
// +build !windows

package wg

func (w *wireGuard) initNetwork() error {
	return configureLinkAddress(w.ifce.GetInterfaceName(), w.ifce.GetLocalAddress(), int(w.ifce.GetInterfaceMtu()), w.svcLogger)
}

func (w *wireGuard) cleanupNetwork() {
	log := w.svcLogger.WithField("op", "cleanupNetwork")
	if w.useGvisorNet {
		log.Info("skip network cleanup for gvisor netstack")
		return
	}
	teardownLink(w.ifce.GetInterfaceName(), w.svcLogger)
}
