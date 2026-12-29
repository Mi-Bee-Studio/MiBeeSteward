// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

package routes

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/config"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/service/demoseed"
)

type rateLimiters struct {
	login  *middleware.RateLimiter
	global *middleware.RateLimiter
	scan   *middleware.ScanRateLimiter
}

func newRateLimiters(cfg *config.Config) rateLimiters {
	loginRate := cfg.RateLimit.LoginPerMinute
	if loginRate <= 0 {
		loginRate = 10
	}
	globalRate := cfg.RateLimit.GlobalPerMinute
	if globalRate <= 0 {
		globalRate = 100
	}
	scanRate := cfg.RateLimit.ScanPerMinute
	if scanRate <= 0 {
		scanRate = 10
	}
	return rateLimiters{
		login:  middleware.NewRateLimiter(loginRate/60.0, int(loginRate)),
		global: middleware.NewRateLimiter(globalRate/60.0, int(globalRate)),
		scan:   middleware.NewScanRateLimiter(int(scanRate)),
	}
}

// installCoreMiddleware wires the shared HTTP middleware chain:
// RequestID → RealIP → Logging → Metrics → Recoverer → CORS → SecurityHeaders →
// CSRF → global rate limiter. RealIP only honors X-Forwarded-For when the TCP
// peer is in server.trusted_proxies (default empty = trust no proxy).
func installCoreMiddleware(r chi.Router, cfg *config.Config, globalLimiter *middleware.RateLimiter) {
	r.Use(chimw.RequestID)
	r.Use(middleware.RealIP(middleware.ParseCIDRs(cfg.Server.TrustedProxies)))
	r.Use(middleware.Logging)
	r.Use(middleware.Metrics)
	r.Use(chimw.Recoverer)
	r.Use(middleware.CORS(cfg.CORS.AllowedOrigins))
	r.Use(middleware.SecurityHeaders(cfg.Server.FrameAncestors))
	r.Use(middleware.CSRF)
	r.Use(globalLimiter.Middleware)
}

// registerDemoRoutes seeds the fictional RFC 5737 inventory on an empty DB
// when demo mode is enabled and returns the activity ticker for shutdown.
func registerDemoRoutes(r chi.Router, cfg *config.Config, dbConn *sql.DB, logger *slog.Logger) *demoseed.Activity {
	if !cfg.Server.DemoMode {
		return nil
	}
	if demoseed.IsDemoEmpty(dbConn) {
		if err := demoseed.Seed(context.Background(), dbConn, logger); err != nil {
			logger.Warn("demo seed failed", "error", err)
		}
	} else {
		logger.Info("demo mode active; database not empty, skipping seed")
	}
	activity := demoseed.StartActivity(dbConn, logger)
	r.Get("/api/v1/demo/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"demo": true}`))
	})
	r.With(middleware.RequireCapability(domain.CapDeviceWrite)).Post("/api/v1/demo/wipe", func(w http.ResponseWriter, req *http.Request) {
		if err := demoseed.Wipe(req.Context(), dbConn); err != nil {
			handler.Error(w, http.StatusInternalServerError, "failed to wipe demo data")
			return
		}
		handler.Success(w, map[string]string{"message": "demo data wiped; scan a real subnet to populate the inventory"})
	})
	logger.Info("demo mode enabled: fictional inventory seeded, activity ticker running")
	return activity
}
