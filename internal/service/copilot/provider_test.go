// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero
// General Public License v3.0 or later; see LICENSE for the full text. A
// commercial license is available for use cases the AGPL does not accommodate;
// see LICENSE-COMMERCIAL.md.

package copilot

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/config"
)

func providerConfig(url string) config.CopilotConfig {
	return config.CopilotConfig{
		Enabled:        true,
		Provider:       config.CopilotProviderConfig{Type: "openai_compatible", BaseURL: url, Model: "test-model", APIKey: "test-key"},
		TimeoutSeconds: 2, MaxConcurrency: 1, MaxInputTokens: 1000, MaxInputBytes: 8192,
		MaxOutputTokens: 100, MaxRequestsPerDay: 10, MaxTokensPerDay: 10000,
	}
}

func TestOpenAIProviderContract(t *testing.T) {
	var gotPath, gotAuth string
	var gotBody map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		require.NoError(t, json.NewDecoder(r.Body).Decode(&gotBody))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"explanation"}}],"usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15}}`))
	}))
	defer server.Close()
	provider, err := NewOpenAIProvider(providerConfig(server.URL + "/v1"))
	require.NoError(t, err)
	result, err := provider.Complete(context.Background(), Prompt{System: "system", User: `{"x":1}`})
	require.NoError(t, err)
	require.Equal(t, "/v1/chat/completions", gotPath)
	require.Equal(t, "Bearer test-key", gotAuth)
	require.Equal(t, "test-model", gotBody["model"])
	require.Equal(t, false, gotBody["stream"])
	require.Equal(t, float64(100), gotBody["max_tokens"])
	require.Equal(t, "explanation", result.Content)
	require.Equal(t, 15, result.Usage.TotalTokens)
}

func TestOpenAIProviderDisabledHasNoClient(t *testing.T) {
	provider, err := NewOpenAIProvider(config.CopilotConfig{})
	require.ErrorIs(t, err, ErrDisabled)
	require.Nil(t, provider)
}

func TestOpenAIProviderRejectsRedirectAndInvalidResponses(t *testing.T) {
	t.Run("redirect", func(t *testing.T) {
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`ok`)) }))
		defer target.Close()
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) }))
		defer server.Close()
		provider, err := NewOpenAIProvider(providerConfig(server.URL))
		require.NoError(t, err)
		_, err = provider.Complete(context.Background(), Prompt{})
		var providerErr *ProviderError
		require.ErrorAs(t, err, &providerErr)
		require.Equal(t, http.StatusFound, providerErr.Status)
	})
	t.Run("invalid json", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`not-json`)) }))
		defer server.Close()
		provider, err := NewOpenAIProvider(providerConfig(server.URL))
		require.NoError(t, err)
		_, err = provider.Complete(context.Background(), Prompt{})
		require.ErrorIs(t, err, ErrInvalidResponse)
	})
	t.Run("oversize", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(strings.Repeat("x", maxProviderResponseBytes+1)))
		}))
		defer server.Close()
		provider, err := NewOpenAIProvider(providerConfig(server.URL))
		require.NoError(t, err)
		_, err = provider.Complete(context.Background(), Prompt{})
		require.ErrorIs(t, err, ErrInvalidResponse)
	})
}

func TestOpenAIProviderTimeoutClass(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		<-release
	}))
	defer server.Close()
	cfg := providerConfig(server.URL)
	cfg.TimeoutSeconds = 1
	provider, err := NewOpenAIProvider(cfg)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = provider.Complete(ctx, Prompt{})
	close(release)
	var providerErr *ProviderError
	require.True(t, errors.As(err, &providerErr))
	require.Equal(t, "timeout", providerErr.Class)
}
