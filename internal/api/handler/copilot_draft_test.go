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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"
)

func TestCopilotDraftFingerprintErrors(t *testing.T) {
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
	defer provider.Close()
	h, _, _, _ := copilotHandlerFixture(t, provider.URL)

	// No chi route context: the uuid parameter is empty -> 400 before any work.
	rec := httptest.NewRecorder()
	h.DraftFingerprint(rec, httptest.NewRequest(http.MethodPost, "/devices//fingerprint-drafts/ai", nil))
	require.Equal(t, http.StatusBadRequest, rec.Code)

	// Unknown device: the service error is mapped and audited, never a 200.
	r := chi.NewRouter()
	r.Post("/devices/{uuid}/fingerprint-drafts/ai", h.DraftFingerprint)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/devices/does-not-exist/fingerprint-drafts/ai", nil))
	require.NotEqual(t, http.StatusOK, rec.Code)
}
