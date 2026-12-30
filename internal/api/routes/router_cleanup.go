// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package routes

func (w *routerWiring) cleanup() func() {
	return func() {
		// Stop the bounded vantage probe dispatch loop (context cancel is
		// idempotent, unlike closing a channel twice).
		w.probeDispatchCancel()
		// Same guarded stop for the quality metrics loop (#608): its Analyze
		// reads probe_results and must not race the DB close.
		select {
		case <-w.probeQualityStop:
			// already stopped
		default:
			close(w.probeQualityStop)
		}
		// And the autogen sweep (#606): same read/write surface.
		select {
		case <-w.probeAutogenStop:
			// already stopped
		default:
			close(w.probeAutogenStop)
		}
		// Stop the device-metrics refresher BEFORE the DB close, its tick
		// runs aggregate COUNTs against dbConn (#333).
		w.deviceMetricsCancel()
		if w.demoActivity != nil {
			w.demoActivity.Stop()
		}
		if w.scanScheduler != nil {
			w.scanScheduler.Stop()
		}
		// Stop the probe engine (拨测) BEFORE the DB close，an in-flight probe
		// writes probe_results / probe_tls_certs and must not race db.Close().
		// Stop() cancels the tick loop and waits for the in-flight tick.
		w.probeEngine.Stop()
		// Stop the lease sweeper BEFORE the DB close, its sweepOnce runs
		// UPDATE devices + recordDeviceLost (change_log INSERT) and must not
		// race db.Close(). Cancel unblocks an in-flight sweep's ctx-aware DB
		// calls, then Stop() waits for the goroutine to fully exit. (#163)
		w.leaseSweepCancel()
		w.leaseSweeper.Stop()
		// Stop the reconciliation job BEFORE the DB close, its scan reads
		// devices/networks and must not race db.Close().
		w.reconcileCancel()
		w.reconciler.Stop()
		// Stop the host_services uuid backfill ticker BEFORE the DB close
		// (#612); same race shape as the reconciler above.
		w.hsBackfillCancel()
		// Stop the passive discovery sources + coordinator BEFORE the DB close;
		// the coordinator's known-host pre-check and the sources' walks hold
		// open DB/SNMP handles that must not race db.Close().
		if w.peerCancel != nil {
			w.peerCancel()
		}
		if w.peerReporter != nil {
			w.peerReporter.Stop()
		}
		if w.discCancel != nil {
			w.discCancel()
		}
		if w.trapReceiver != nil {
			w.trapReceiver.Stop()
		}
		// Discovery announcers (#729): DB-independent sockets, but stopped
		// with everything else so the process exits quiet.
		if w.discoveryMDNS != nil {
			w.discoveryMDNS.Stop()
		}
		if w.discoveryUDP != nil {
			w.discoveryUDP.Stop()
		}
		w.discSvc.Stop()
		// Wait for the raw-frame listeners to exit (bounded ~1s: their socket
		// reads carry a 1s deadline and re-check ctx each pass) before the
		// later stops, nothing may Emit into a torn-down coordinator.
		w.frameSrcWG.Wait()
		w.cleanupSvc.Stop()
		if w.configBackupSvc != nil {
			w.configBackupSvc.Stop()
		}
		if w.listenWatchCancel != nil {
			w.listenWatchCancel()
		}
		// Stop the rule engine BEFORE the dispatcher, it holds a Watcher
		// subscriber and calls dispatcher.Dispatch; stopping it first prevents
		// in-flight dispatch attempts against a stopped dispatcher.
		w.ruleEngine.Stop()
		// Agent liveness watcher: same ordering rationale (it feeds the
		// recorder → rule engine chain).
		w.agentWatcher.Stop()
		// Agent update loops: hold *db.Queries handles, stop + await them
		// before the DB close.
		if w.agentUpdateCancel != nil {
			w.agentUpdateCancel()
		}
		w.agentUpdateWG.Wait()
		// Wake verifier/scheduler: stops its tickers before the DB close.
		if w.wakeSvc != nil {
			w.wakeSvc.Stop()
		}
		// Stop the notification dispatcher's worker goroutines too. Without
		// this, the 3 workers (and their *db.Queries handle) outlive graceful
		// shutdown and race against db.Close() in main.go.
		w.notificationDispatcher.Stop()
		// Stop the rate-limiter cleanup goroutines (process-lifetime, but
		// close cleanly instead of leaking). (#163)
		w.loginLimiter.Stop()
		w.globalLimiter.Stop()
		w.scanLimiter.Stop()
		// Close the probe_ext side database last: every consumer above (probe
		// engine phase sink, episode detector, quality history rollup, the
		// retention sweeper) has stopped by now. Without this the handle
		// outlives shutdown — harmless at process exit, but it keeps the file
		// locked for tests and in-process restarts on Windows.
		if w.probeExtStore != nil {
			_ = w.probeExtStore.Close()
		}
	}
}
