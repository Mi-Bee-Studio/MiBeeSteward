// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"mibee-steward/internal/config"
)

func TestGetLogTailHandler(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{}
	cfg.Database.SQLite.Path = filepath.Join(dir, "mibee.db")
	h := &SettingsHandler{cfg: cfg}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/settings/system-log", nil)
	rec := httptest.NewRecorder()
	h.GetLogTail(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing log: code = %d, want 404 (%s)", rec.Code, rec.Body.String())
	}

	if err := os.WriteFile(filepath.Join(dir, "info.log"), []byte("one\ntwo\nthree\nfour\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/settings/system-log?lines=2", nil)
	rec = httptest.NewRecorder()
	h.GetLogTail(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "\"line_count\":2") || !strings.Contains(body, "four") || strings.Contains(body, "one") {
		t.Fatalf("tail body = %s", body)
	}

	// A file past the 4 MiB cap exercises the seek-to-tail branch.
	if err := os.WriteFile(filepath.Join(dir, "info.log"), []byte(strings.Repeat("x\n", (4<<20)+10)), 0o644); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/settings/system-log?lines=1", nil)
	rec = httptest.NewRecorder()
	h.GetLogTail(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("big file: code = %d", rec.Code)
	}

	// An invalid lines value falls back to the default instead of failing.
	req = httptest.NewRequest(http.MethodGet, "/api/v1/settings/system-log?lines=abc", nil)
	rec = httptest.NewRecorder()
	h.GetLogTail(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("invalid lines: code = %d", rec.Code)
	}
}
