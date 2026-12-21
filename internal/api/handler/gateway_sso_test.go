// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/api/middleware"
	"mibee-steward/internal/config"
	"mibee-steward/internal/service"
	"mibee-steward/internal/testutil"
)

// setupGatewaySSOServer builds the fnOS shape: the whole mux is wrapped in
// GatewayAuth (in production only the Unix-socket listener is), and the
// desktop launch route sits next to the auth API.
func setupGatewaySSOServer(t *testing.T) *httptest.Server {
	t.Helper()

	dbConn, err := testutil.SetupTestDBFromSchema()
	if err != nil {
		t.Fatalf("setup test DB: %v", err)
	}
	t.Cleanup(func() { dbConn.Close() })

	cfg := &config.Config{
		Server:  config.ServerConfig{Port: 8080},
		Auth:    config.AuthConfig{JWTSecret: "test-secret-key-for-tests", TokenExpiry: "1h"},
		Storage: config.StorageConfig{UploadPath: t.TempDir(), MaxFileSize: 1024 * 1024},
	}
	middleware.SetJWTAuth(cfg.Auth.JWTSecret)
	blacklist := service.NewTokenBlacklist()
	middleware.SetTokenBlacklist(blacklist)

	userSvc := service.NewUserService(dbConn, cfg.Auth.JWTSecret, time.Hour, cfg.Auth.PasswordPolicy)
	if _, err := userSvc.SeedAdmin(context.Background(), "admin@localhost", "CorrectHorse!42Battery"); err != nil {
		t.Fatalf("seed admin: %v", err)
	}
	userHandler := handler.NewUserHandler(userSvc, cfg, service.NewAuditRepository(dbConn), blacklist)

	mux := chi.NewMux()
	mux.Get("/app/mibee-steward", userHandler.GatewayLaunch)
	mux.Get("/app/mibee-steward/*", userHandler.GatewayLaunch)
	mux.Mount("/api/v1/auth", userHandler.Routes())

	srv := httptest.NewServer(middleware.GatewayAuth(mux))
	t.Cleanup(srv.Close)
	return srv
}

// launch performs the desktop entry request without following the redirect.
func launch(t *testing.T, srv *httptest.Server, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/app/mibee-steward", nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func exchange(t *testing.T, srv *httptest.Server, code string) *http.Response {
	t.Helper()
	body := strings.NewReader("{ \"code\": " + strconv.Quote(code) + " }")
	resp, err := http.Post(srv.URL+"/api/v1/auth/gateway-exchange", "application/json", body)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func ssoCodeFrom(t *testing.T, location string) string {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil {
		t.Fatalf("parse location %q: %v", location, err)
	}
	vals, err := url.ParseQuery(u.Fragment)
	if err != nil {
		t.Fatalf("parse fragment %q: %v", u.Fragment, err)
	}
	return vals.Get("sso")
}

// TestGatewaySSO_AdminLaunchAndExchange is the whole desktop contract: a NAS
// admin launch yields a one-time code, redeeming it yields a normal session,
// and the code cannot be replayed.
func TestGatewaySSO_AdminLaunchAndExchange(t *testing.T) {
	srv := setupGatewaySSOServer(t)

	resp := launch(t, srv, map[string]string{
		"X-Trim-Userid":   "1000",
		"X-Trim-Username": "admin",
		"X-Trim-Isadmin":  "true",
	})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("launch status = %d, want 303", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, "http://127.0.0.1:8080/login#sso=") {
		t.Fatalf("launch location = %q, want http://127.0.0.1:8080/login#sso=...", loc)
	}
	code := ssoCodeFrom(t, loc)
	if code == "" {
		t.Fatal("launch location carries no sso code")
	}

	resp2 := exchange(t, srv, code)
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("exchange status = %d, want 200", resp2.StatusCode)
	}
	var lr struct {
		Token string `json:"token"`
		User  struct {
			Username string `json:"username"`
			Role     string `json:"role"`
		} `json:"user"`
	}
	if err := json.NewDecoder(resp2.Body).Decode(&lr); err != nil {
		t.Fatalf("decode exchange response: %v", err)
	}
	if lr.Token == "" || lr.User.Username != "admin" || lr.User.Role != "admin" {
		t.Errorf("exchange = {token:%q user:%+v}, want admin session", lr.Token, lr.User)
	}
	cookies := resp2.Cookies()
	if len(cookies) == 0 || cookies[0].Name != "token" || cookies[0].Value != lr.Token {
		t.Errorf("exchange cookies = %+v, want token=<jwt>", cookies)
	}

	// Replay: the code was consumed by the first exchange.
	if resp3 := exchange(t, srv, code); resp3.StatusCode != http.StatusUnauthorized {
		t.Errorf("replayed code status = %d, want 401", resp3.StatusCode)
	}
}

// TestGatewaySSO_NonAdminAndDirectAccess: only a NAS admin gets a code. A
// non-admin NAS user, and a direct TCP request (no gateway identity), land on
// the ordinary login page.
func TestGatewaySSO_NonAdminAndDirectAccess(t *testing.T) {
	srv := setupGatewaySSOServer(t)

	cases := map[string]map[string]string{
		"non-admin": {"X-Trim-Username": "guest", "X-Trim-Isadmin": "false"},
		"direct":    nil,
	}
	for name, headers := range cases {
		t.Run(name, func(t *testing.T) {
			resp := launch(t, srv, headers)
			if resp.StatusCode != http.StatusSeeOther {
				t.Fatalf("status = %d, want 303", resp.StatusCode)
			}
			loc := resp.Header.Get("Location")
			if loc != "http://127.0.0.1:8080/login" {
				t.Errorf("location = %q, want the plain login page", loc)
			}
		})
	}
}
