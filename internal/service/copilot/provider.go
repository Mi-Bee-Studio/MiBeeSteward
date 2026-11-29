// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero
// General Public License v3.0 or later; see LICENSE for the full text. A
// commercial license is available for use cases the AGPL does not accommodate;
// see LICENSE-COMMERCIAL.md.

// Package copilot implements the optional, default-off AI assistance layer
// (#788). It has no tools and no write path: the deterministic diagnosis and
// identity services remain authoritative.
package copilot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"mibee-steward/internal/config"
)

const maxProviderResponseBytes = 1 << 20

var (
	ErrProvider        = errors.New("copilot provider request failed")
	ErrInvalidResponse = errors.New("copilot provider returned an invalid response")
)

type ProviderError struct {
	Status int
	Class  string
	Err    error
}

func (e *ProviderError) Error() string { return e.Err.Error() }
func (e *ProviderError) Unwrap() error { return e.Err }

type Prompt struct {
	System string `json:"system"`
	User   string `json:"user"`
}

type Completion struct {
	Content string
	Usage   Usage
}

type Usage struct {
	PromptTokens     int
	CompletionTokens int
	TotalTokens      int
}

type Provider interface {
	Complete(context.Context, Prompt) (Completion, error)
}

type OpenAIProvider struct {
	baseURL string
	apiKey  string
	model   string
	maxOut  int
	client  *http.Client
}

func NewOpenAIProvider(cfg config.CopilotConfig) (*OpenAIProvider, error) {
	if !cfg.Enabled {
		return nil, ErrDisabled
	}
	if err := config.ValidateCopilot(cfg); err != nil {
		return nil, err
	}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		IdleConnTimeout:     30 * time.Second,
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 4,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   time.Duration(cfg.TimeoutSeconds) * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &OpenAIProvider{
		baseURL: strings.TrimRight(cfg.Provider.BaseURL, "/"),
		apiKey:  cfg.Provider.APIKey,
		model:   cfg.Provider.Model,
		maxOut:  cfg.MaxOutputTokens,
		client:  client,
	}, nil
}

func (p *OpenAIProvider) Complete(ctx context.Context, prompt Prompt) (Completion, error) {
	body := map[string]any{
		"model": p.model,
		"messages": []map[string]string{
			{"role": "system", "content": prompt.System},
			{"role": "user", "content": prompt.User},
		},
		"temperature": 0.2,
		"max_tokens":  p.maxOut,
		"stream":      false,
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return Completion{}, &ProviderError{Class: "encode", Err: fmt.Errorf("%w: encode request: %v", ErrProvider, err)}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/chat/completions", bytes.NewReader(raw))
	if err != nil {
		return Completion{}, &ProviderError{Class: "request", Err: fmt.Errorf("%w: build request: %v", ErrProvider, err)}
	}
	req.Header.Set("Content-Type", "application/json")
	if p.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.apiKey)
	}
	res, err := p.client.Do(req)
	if err != nil {
		class := "network"
		if errors.Is(err, context.DeadlineExceeded) {
			class = "timeout"
		} else if errors.Is(err, context.Canceled) {
			class = "canceled"
		}
		return Completion{}, &ProviderError{Class: class, Err: fmt.Errorf("%w: %w", ErrProvider, err)}
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return Completion{}, &ProviderError{
			Status: res.StatusCode,
			Class:  "upstream_status",
			Err:    fmt.Errorf("%w: HTTP %d", ErrProvider, res.StatusCode),
		}
	}
	limited := io.LimitReader(res.Body, maxProviderResponseBytes+1)
	responseBytes, err := io.ReadAll(limited)
	if err != nil {
		return Completion{}, &ProviderError{Class: "read", Err: fmt.Errorf("%w: read response: %v", ErrProvider, err)}
	}
	if len(responseBytes) > maxProviderResponseBytes {
		return Completion{}, &ProviderError{Class: "response_too_large", Err: fmt.Errorf("%w: response exceeds safety limit", ErrInvalidResponse)}
	}
	var payload struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
			TotalTokens      int `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(responseBytes, &payload); err != nil {
		return Completion{}, &ProviderError{Class: "decode", Err: fmt.Errorf("%w: decode response: %v", ErrInvalidResponse, err)}
	}
	if len(payload.Choices) == 0 || strings.TrimSpace(payload.Choices[0].Message.Content) == "" {
		return Completion{}, &ProviderError{Class: "empty", Err: fmt.Errorf("%w: empty completion", ErrInvalidResponse)}
	}
	usage := Usage(payload.Usage)
	if usage.TotalTokens == 0 {
		usage.TotalTokens = usage.PromptTokens + usage.CompletionTokens
	}
	return Completion{Content: payload.Choices[0].Message.Content, Usage: usage}, nil
}
