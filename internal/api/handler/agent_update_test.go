// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

package handler_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"testing/fstest"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"mibee-steward/internal/agentupdate"
	"mibee-steward/internal/api/handler"
	"mibee-steward/internal/config"
	sqldb "mibee-steward/internal/db"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/service"
	"mibee-steward/internal/testutil"
)

type agentUpdateHandlerEnv struct {
	srv       *httptest.Server
	queries   *sqldb.Queries
	cmdSvc    *service.AgentCommandService
	updateSvc *service.AgentUpdateService
	artifact  []byte
}

func setupAgentUpdateHandlerEnv(t *testing.T, remoteOps bool) *agentUpdateHandlerEnv {
	t.Helper()
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	queries := sqldb.New(conn)
	settings, err := service.NewSettingsService(conn)
	require.NoError(t, err)

	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	artifact := []byte("agent-gzip-bytes-v0.12.0")
	sum := sha256.Sum256(artifact)
	manifestRaw, err := agentupdate.SignManifest(agentupdate.Manifest{
		Version: "v0.12.0",
		Artifacts: []agentupdate.Artifact{{
			OS: "linux", Arch: "amd64", Filename: "mibee-agent-linux-amd64.gz",
			SHA256: hex.EncodeToString(sum[:]), Size: int64(len(artifact)), Compression: "gzip",
		}},
	}, priv, "")
	require.NoError(t, err)
	mgr, err := agentupdate.NewManager(agentupdate.Options{
		CacheDir:   t.TempDir(),
		PublicKeys: []string{base64.StdEncoding.EncodeToString(pub)},
		Embedded: fstest.MapFS{
			"manifest.json":                        {Data: manifestRaw},
			"artifacts/mibee-agent-linux-amd64.gz": {Data: artifact},
		},
	})
	require.NoError(t, err)

	cfg := &config.Config{AgentFleet: config.AgentFleetConfig{
		RemoteOpsEnabled:        remoteOps,
		OfflineThresholdMinutes: 10,
	}}
	cmdSvc := service.NewAgentCommandService(queries, remoteOps, false)
	upSvc := service.NewAgentUpdateService(queries, cmdSvc, mgr, cfg, settings, nil)
	cmdSvc.SetMinVersionSource(upSvc.MinAgentVersion)

	// Use a minimal router mirroring the production routes.
	h := handler.NewAgentUpdateHandler(upSvc, nil)
	cmdH := handler.NewAgentCommandHandler(queries, cmdSvc, nil).SetUpdateService(upSvc)
	r := chi.NewMux()
	r.Get("/api/v1/agents/update/artifacts/{os}/{arch}", h.Artifact)
	r.Get("/api/v1/agents/update/policy", h.GetPolicy)
	r.Put("/api/v1/agents/update/policy", h.PutPolicy)
	r.Post("/api/v1/agents/{agentId}/update", h.Upgrade)
	r.Post("/api/v1/agents/{agentId}/rollback", h.Rollback)
	r.Post("/api/v1/agents/{agentId}/commands", cmdH.Create)
	r.Get("/api/v1/agents/status", cmdH.FleetStatus)

	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	return &agentUpdateHandlerEnv{srv: srv, queries: queries, cmdSvc: cmdSvc, updateSvc: upSvc, artifact: artifact}
}

func handlerAgentMeta(version string) *domain.AgentMeta {
	return &domain.AgentMeta{
		Version:           version,
		GoVersion:         "rust/x86_64",
		Hostname:          "agent-host",
		OS:                "linux",
		Arch:              "amd64",
		InstallMode:       "binary",
		UpdateCapable:     true,
		SupportedCommands: []string{"scan", "probe", "wake", "agent-update", "agent-rollback"},
		SupportedModules:  []string{"icmp", "http"},
	}
}

func registerHandlerAgent(t *testing.T, env *agentUpdateHandlerEnv, id string, meta *domain.AgentMeta) {
	t.Helper()
	require.NoError(t, env.cmdSvc.UpsertAgentStatus(context.Background(), id, meta, 0, "192.168.1.20"))
}

func TestAgentUpdateHandler_ArtifactDownload(t *testing.T) {
	env := setupAgentUpdateHandlerEnv(t, true)

	resp, err := http.Get(env.srv.URL + "/api/v1/agents/update/artifacts/linux/amd64")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, env.artifact, body)
	require.Equal(t, "application/gzip", resp.Header.Get("Content-Type"))
	require.Equal(t, strconv.Itoa(len(env.artifact)), resp.Header.Get("Content-Length"))
	require.Equal(t, "gzip", resp.Header.Get("X-Agent-Compression"))
	require.Len(t, resp.Header.Get("X-Agent-SHA256"), 64)
	require.Contains(t, resp.Header.Get("Content-Disposition"), "mibee-agent-linux-amd64.gz")

	// Path parameters are case-insensitive.
	resp2, err := http.Get(env.srv.URL + "/api/v1/agents/update/artifacts/LINUX/AMD64")
	require.NoError(t, err)
	defer resp2.Body.Close()
	require.Equal(t, http.StatusOK, resp2.StatusCode)

	// Unknown platform -> 404.
	resp3, err := http.Get(env.srv.URL + "/api/v1/agents/update/artifacts/windows/amd64")
	require.NoError(t, err)
	defer resp3.Body.Close()
	require.Equal(t, http.StatusNotFound, resp3.StatusCode)
	var errBody map[string]string
	require.NoError(t, json.NewDecoder(resp3.Body).Decode(&errBody))
	require.Contains(t, errBody["error"], "not found")
}

func TestAgentUpdateHandler_NilServiceUnavailable(t *testing.T) {
	h := handler.NewAgentUpdateHandler(nil, nil)
	r := chi.NewMux()
	r.Get("/api/v1/agents/update/policy", h.GetPolicy)
	r.Put("/api/v1/agents/update/policy", h.PutPolicy)
	r.Get("/api/v1/agents/update/artifacts/{os}/{arch}", h.Artifact)
	r.Post("/api/v1/agents/{agentId}/update", h.Upgrade)
	r.Post("/api/v1/agents/{agentId}/rollback", h.Rollback)
	srv := httptest.NewServer(r)
	defer srv.Close()

	cases := []struct{ method, path string }{
		{http.MethodGet, "/api/v1/agents/update/policy"},
		{http.MethodPut, "/api/v1/agents/update/policy"},
		{http.MethodGet, "/api/v1/agents/update/artifacts/linux/amd64"},
		{http.MethodPost, "/api/v1/agents/a1/update"},
		{http.MethodPost, "/api/v1/agents/a1/rollback"},
	}
	for _, tc := range cases {
		req, _ := http.NewRequest(tc.method, srv.URL+tc.path, nil)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, "%s %s", tc.method, tc.path)
	}
}

func TestAgentUpdateHandler_PolicyEndpoints(t *testing.T) {
	env := setupAgentUpdateHandlerEnv(t, true)

	resp, err := http.Get(env.srv.URL + "/api/v1/agents/update/policy")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var ov service.AgentUpdateOverview
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&ov))
	resp.Body.Close()
	require.Equal(t, 1, ov.Policy.BatchSize)
	require.True(t, ov.Manifest.Available)
	require.Equal(t, "v0.12.0", ov.Manifest.Version)
	require.True(t, ov.RemoteOpsEnabled)

	put := func(body string) *http.Response {
		req, _ := http.NewRequest(http.MethodPut, env.srv.URL+"/api/v1/agents/update/policy", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		r, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		return r
	}

	// Valid update.
	resp = put("{\"desired_version\":\"0.12.0\",\"min_agent_version\":\"0.11.0\",\"batch_size\":3,\"auto_converge\":true}")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var saved service.AgentUpdateOverview
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&saved))
	resp.Body.Close()
	require.Equal(t, "v0.12.0", saved.Policy.DesiredVersion)
	require.Equal(t, "v0.11.0", saved.Policy.MinAgentVersion)
	require.Equal(t, 3, saved.Policy.BatchSize)
	require.True(t, saved.Policy.AutoConverge)

	// GET reflects saved overlay.
	resp, err = http.Get(env.srv.URL + "/api/v1/agents/update/policy")
	require.NoError(t, err)
	var got service.AgentUpdateOverview
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&got))
	resp.Body.Close()
	require.Equal(t, saved.Policy, got.Policy)

	// Invalid bodies/policies -> 400.
	for _, body := range []string{
		"not-json",
		"{\"batch_size\":101}",
		"{\"auto_converge\":true}",
		"{\"desired_version\":\"v9.9.9\",\"batch_size\":1}",
	} {
		resp = put(body)
		resp.Body.Close()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, body)
	}

	// Fleet status endpoint is enriched with policy/manifest.
	registerHandlerAgent(t, env, "agent-1", handlerAgentMeta("v0.11.0"))
	resp, err = http.Get(env.srv.URL + "/api/v1/agents/status")
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var fleet service.FleetStatusEnvelope
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&fleet))
	resp.Body.Close()
	require.Equal(t, 1, fleet.Total)
	require.Equal(t, "v0.12.0", fleet.Policy.DesiredVersion)
	require.True(t, fleet.Manifest.Available)
	require.Equal(t, "outdated", fleet.Agents[0].VersionState)
	require.True(t, fleet.Agents[0].MinVersionOK)
}

func TestAgentUpdateHandler_UpgradeRollbackEndpoints(t *testing.T) {
	env := setupAgentUpdateHandlerEnv(t, true)
	registerHandlerAgent(t, env, "agent-1", handlerAgentMeta("v0.11.0"))

	post := func(path string) (*http.Response, map[string]interface{}) {
		resp, err := http.Post(env.srv.URL+path, "application/json", nil)
		require.NoError(t, err)
		var body map[string]interface{}
		_ = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		return resp, body
	}

	resp, body := post("/api/v1/agents/agent-1/update")
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	require.Equal(t, "agent-update", body["command"])
	require.Equal(t, "pending", body["status"])
	require.Contains(t, body["payload"], "\"download_path\":\"/api/v1/agents/update/artifacts/linux/amd64\"")

	// In-flight conflict -> 409 for another update or rollback.
	resp, body = post("/api/v1/agents/agent-1/update")
	require.Equal(t, http.StatusConflict, resp.StatusCode)
	require.Contains(t, body["error"], "in progress")
	resp, body = post("/api/v1/agents/agent-1/rollback")
	require.Equal(t, http.StatusConflict, resp.StatusCode)
	require.Contains(t, body["error"], "in progress")

	// Unknown agent -> 404.
	resp, _ = post("/api/v1/agents/does-not-exist/update")
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	resp, _ = post("/api/v1/agents/does-not-exist/rollback")
	require.Equal(t, http.StatusNotFound, resp.StatusCode)

	// Package-managed agent -> 409 with the directing reason.
	pkg := handlerAgentMeta("v0.11.0")
	pkg.UpdateCapable = false
	pkg.InstallMode = "package"
	pkg.UpdateReason = "managed by the system package manager; upgrade with apt/dnf or your package manager"
	registerHandlerAgent(t, env, "agent-package", pkg)
	resp, body = post("/api/v1/agents/agent-package/update")
	require.Equal(t, http.StatusConflict, resp.StatusCode)
	require.Contains(t, body["error"], "package manager")
	resp, body = post("/api/v1/agents/agent-package/rollback")
	require.Equal(t, http.StatusConflict, resp.StatusCode)
	require.Contains(t, body["error"], "package manager")

	// Remote ops disabled -> 403.
	offEnv := setupAgentUpdateHandlerEnv(t, false)
	registerHandlerAgent(t, offEnv, "agent-1", handlerAgentMeta("v0.11.0"))
	resp, body = func() (*http.Response, map[string]interface{}) {
		r, err := http.Post(offEnv.srv.URL+"/api/v1/agents/agent-1/update", "application/json", nil)
		require.NoError(t, err)
		var b map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&b)
		r.Body.Close()
		return r, b
	}()
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	require.Contains(t, body["error"], "disabled")
}

func TestAgentUpdateHandler_CommandEndpointGuards(t *testing.T) {
	env := setupAgentUpdateHandlerEnv(t, true)
	registerHandlerAgent(t, env, "agent-old", handlerAgentMeta("v0.11.0"))

	postCmd := func(agentID, command string) (*http.Response, map[string]interface{}) {
		payload, _ := json.Marshal(map[string]interface{}{"command": command, "payload": map[string]interface{}{"targets": ""}})
		resp, err := http.Post(env.srv.URL+"/api/v1/agents/"+agentID+"/commands", "application/json", bytes.NewReader(payload))
		require.NoError(t, err)
		var body map[string]interface{}
		_ = json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		return resp, body
	}

	// Direct update/rollback enqueue through the generic endpoint is rejected.
	resp, body := postCmd("agent-old", "agent-update")
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Contains(t, body["error"], "/api/v1/agents/{agentId}/update")
	resp, _ = postCmd("agent-old", "agent-rollback")
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)

	// Min-version gate -> 403 for work commands on older agents.
	_, err := env.updateSvc.SetPolicy(context.Background(), config.AgentUpdatePolicy{
		DesiredVersion: "v0.12.0", MinAgentVersion: "v0.12.0", BatchSize: 1,
	})
	require.NoError(t, err)
	resp, body = postCmd("agent-old", "scan")
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	require.Contains(t, body["error"], "below the configured minimum")

	// Update lane remains allowed for the below-minimum agent.
	resp, body = postCmd("agent-old", "wake") // wake is also gated
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	resp, _ = http.Post(env.srv.URL+"/api/v1/agents/agent-old/update", "application/json", nil)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	resp.Body.Close()

	// New enough agent passes the gate.
	registerHandlerAgent(t, env, "agent-new", handlerAgentMeta("v0.12.0"))
	resp, _ = postCmd("agent-new", "scan")
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	require.NoError(t, nil)
}
