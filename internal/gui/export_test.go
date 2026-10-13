package gui

import (
	"avsuite/internal/config"
	"avsuite/internal/engine"
	"avsuite/internal/monitor"
)

// monitorForTest installs a monitor as if the protection loop had started it
// with cfg's watch paths, without needing a live signature engine.
func monitorForTest(a *App, cfg *config.Config, eng *engine.Engine) *monitor.Monitor {
	mon := monitor.New(cfg, eng, a.vault)
	a.prot.mu.Lock()
	a.prot.mon, a.prot.monPaths = mon, watchKey(cfg)
	a.prot.mu.Unlock()
	return mon
}
