// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/agentupdate"
	"mibee-steward/internal/config"
	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/testutil"
)

type agentUpdateTestEnv struct {
	conn     *sql.DB
	q        *db.Queries
	settings *SettingsService
	cmdSvc   *AgentCommandService
	svc      *AgentUpdateService
	mgr      *agentupdate.Manager
	artifact []byte
}

func testManifestFS(t *testing.T, priv ed25519.PrivateKey, version, filename string, data []byte) fstest.MapFS {
	t.Helper()
	sum := sha256.Sum256(data)
	raw, err := agentupdate.SignManifest(agentupdate.Manifest{
		Version: version,
		Artifacts: []agentupdate.Artifact{{
			OS: "linux", Arch: "amd64", Filename: filename,
			SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data)),
			Compression: "none",
		}},
	}, priv, "")
	require.NoError(t, err)
	return fstest.MapFS{
		"manifest.json":         {Data: raw},
		"artifacts/" + filename: {Data: data},
	}
}

func newAgentUpdateTestEnv(t *testing.T, remoteOps bool, offlineMinutes int) *agentUpdateTestEnv {
	t.Helper()
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	q := db.New(conn)
	settings, err := NewSettingsService(conn)
	require.NoError(t, err)

	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	artifact := []byte("mibee-agent-binary-v0.12.0")
	fsys := testManifestFS(t, priv, "v0.12.0", "mibee-agent-linux-amd64.bin", artifact)
	mgr, err := agentupdate.NewManager(agentupdate.Options{
		CacheDir:   t.TempDir(),
		PublicKeys: []string{base64.StdEncoding.EncodeToString(pub)},
		Embedded:   fsys,
	})
	require.NoError(t, err)
	require.True(t, mgr.State().Available)

	if offlineMinutes == 0 {
		offlineMinutes = 10
	}
	cfg := &config.Config{AgentFleet: config.AgentFleetConfig{
		RemoteOpsEnabled:        remoteOps,
		OfflineThresholdMinutes: offlineMinutes,
	}}
	cmdSvc := NewAgentCommandService(q, remoteOps, false)
	svc := NewAgentUpdateService(q, cmdSvc, mgr, cfg, settings, nil)
	cmdSvc.SetMinVersionSource(svc.MinAgentVersion)
	return &agentUpdateTestEnv{
		conn: conn, q: q, settings: settings, cmdSvc: cmdSvc, svc: svc, mgr: mgr, artifact: artifact,
	}
}

func capableAgentMeta(version string) *domain.AgentMeta {
	return &domain.AgentMeta{
		Version:           version,
		GoVersion:         "rust/x86_64",
		Hostname:          "host",
		OS:                "linux",
		Arch:              "amd64",
		InstallMode:       "binary",
		UpdateCapable:     true,
		UpdateReason:      "",
		SupportedCommands: []string{"scan", "probe", "wake", "agent-update", "agent-rollback"},
		SupportedModules:  []string{"icmp", "http"},
	}
}

func registerUpdateAgent(t *testing.T, cmdSvc *AgentCommandService, id string, meta *domain.AgentMeta) {
	t.Helper()
	require.NoError(t, cmdSvc.UpsertAgentStatus(context.Background(), id, meta, 0, "192.168.1.10"))
}

func TestAgentCommandService_MinVersionGateAndStatusPersistence(t *testing.T) {
	ctx := context.Background()
	env := newAgentUpdateTestEnv(t, true, 10)

	_, err := env.svc.SetPolicy(ctx, config.AgentUpdatePolicy{MinAgentVersion: "0.11.0", BatchSize: 1})
	require.NoError(t, err)
	require.Equal(t, "v0.11.0", env.svc.MinAgentVersion())

	// Old, dev, unknown and unreported agents cannot receive work commands.
	registerUpdateAgent(t, env.cmdSvc, "old", capableAgentMeta("mibee-agent-rs/0.10.0"))
	registerUpdateAgent(t, env.cmdSvc, "dev", capableAgentMeta("dev"))
	registerUpdateAgent(t, env.cmdSvc, "empty", capableAgentMeta(""))

	for _, id := range []string{"old", "dev", "empty", "never-reported"} {
		_, err := env.cmdSvc.Enqueue(ctx, id, "scan", map[string]interface{}{"targets": ""})
		require.ErrorIs(t, err, ErrAgentVersionBelowMinimum, "agent %s", id)
		// Ops commands are also gated.
		_, err = env.cmdSvc.Enqueue(ctx, id, "restart", nil)
		require.ErrorIs(t, err, ErrAgentVersionBelowMinimum, "ops agent %s", id)
	}

	// Minimum gate is 403-mapped.
	require.True(t, IsAgentUpdateCommand("agent-update"))
	require.True(t, IsAgentUpdateCommand("agent-rollback"))
	require.False(t, IsAgentUpdateCommand("scan"))

	// Update/rollback lanes stay open for below-minimum agents.
	row, err := env.cmdSvc.Enqueue(ctx, "old", "agent-update", map[string]interface{}{"version": "v0.12.0"})
	require.NoError(t, err)
	require.Equal(t, "agent-update", row.Command)
	row, err = env.cmdSvc.Enqueue(ctx, "dev", "agent-rollback", nil)
	require.NoError(t, err)
	require.Equal(t, "agent-rollback", row.Command)

	// New-enough legacy-prefixed agents pass; metadata is normalized/persisted.
	legacy := capableAgentMeta("mibee-agent-rs/0.11.0")
	legacy.UpdateReason = "reason text"
	registerUpdateAgent(t, env.cmdSvc, "legacy", legacy)
	_, err = env.cmdSvc.Enqueue(ctx, "legacy", "scan", map[string]interface{}{"targets": ""})
	require.NoError(t, err)

	st, err := env.q.GetAgentStatus(ctx, "legacy")
	require.NoError(t, err)
	require.Equal(t, "v0.11.0", st.Version)
	require.Equal(t, "linux", st.Os)
	require.Equal(t, "amd64", st.Arch)
	require.Equal(t, "binary", st.InstallMode)
	require.EqualValues(t, 1, st.UpdateCapable)
	require.Equal(t, "reason text", st.UpdateReason)
	require.Equal(t, "scan,probe,wake,agent-update,agent-rollback", st.SupportedCommands)

	// Raising the minimum blocks the previously-passing agent.
	_, err = env.svc.SetPolicy(ctx, config.AgentUpdatePolicy{MinAgentVersion: "v0.12.0", BatchSize: 1})
	require.NoError(t, err)
	_, err = env.cmdSvc.Enqueue(ctx, "legacy", "scan", nil)
	require.ErrorIs(t, err, ErrAgentVersionBelowMinimum)
	_, err = env.cmdSvc.Enqueue(ctx, "legacy", "agent-update", nil)
	require.NoError(t, err)

	// Clearing the minimum unlocks everyone.
	_, err = env.svc.SetPolicy(ctx, config.AgentUpdatePolicy{BatchSize: 1})
	require.NoError(t, err)
	_, err = env.cmdSvc.Enqueue(ctx, "old", "scan", nil)
	require.NoError(t, err)
}

func TestAgentUpdateService_PolicyValidationAndOverlay(t *testing.T) {
	ctx := context.Background()
	env := newAgentUpdateTestEnv(t, true, 10)

	_, err := env.svc.SetPolicy(ctx, config.AgentUpdatePolicy{BatchSize: 101})
	require.ErrorIs(t, err, ErrAgentUpdatePolicyInvalid)

	_, err = env.svc.SetPolicy(ctx, config.AgentUpdatePolicy{AutoConverge: true, BatchSize: 1})
	require.ErrorIs(t, err, ErrAgentUpdatePolicyInvalid)

	_, err = env.svc.SetPolicy(ctx, config.AgentUpdatePolicy{DesiredVersion: "v9.9.9", BatchSize: 1})
	require.ErrorIs(t, err, ErrAgentUpdatePolicyInvalid)
	require.Contains(t, err.Error(), "does not match")

	// Desired matches the active signed manifest (after normalization).
	saved, err := env.svc.SetPolicy(ctx, config.AgentUpdatePolicy{
		DesiredVersion: "0.12.0", MinAgentVersion: "0.11.0", BatchSize: 2, AutoConverge: true,
	})
	require.NoError(t, err)
	require.Equal(t, "v0.12.0", saved.DesiredVersion)
	require.Equal(t, "v0.11.0", saved.MinAgentVersion)
	require.Equal(t, 2, saved.BatchSize)
	require.True(t, saved.AutoConverge)

	var stored config.AgentUpdatePolicy
	require.True(t, env.settings.Get(SettingAgentFleetUpdatePolicy, &stored))
	require.Equal(t, saved, stored)
	require.Equal(t, saved, env.svc.EffectivePolicy())

	ov := env.svc.Overview()
	require.Equal(t, saved, ov.Policy)
	require.True(t, ov.Manifest.Available)
	require.Equal(t, "v0.12.0", ov.Manifest.Version)
	require.True(t, ov.RemoteOpsEnabled)
	require.Equal(t, 10, ov.OfflineThresholdMinutes)

	// Empty manifest + desired -> unavailable.
	emptyMgr, err := agentupdate.NewManager(agentupdate.Options{
		PublicKeys: []string{base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))},
		Embedded:   fstest.MapFS{},
	})
	require.NoError(t, err)
	noManifestSvc := NewAgentUpdateService(env.q, env.cmdSvc, emptyMgr, &config.Config{}, env.settings, nil)
	_, err = noManifestSvc.SetPolicy(ctx, config.AgentUpdatePolicy{DesiredVersion: "v0.12.0", BatchSize: 1})
	require.ErrorIs(t, err, ErrAgentManifestUnavailable)
	_, _, err = noManifestSvc.OpenArtifact("linux", "amd64")
	require.ErrorIs(t, err, ErrAgentManifestUnavailable)

	// Nil settings -> config-only policy overlay is read-only (503).
	cfg := &config.Config{AgentFleet: config.AgentFleetConfig{
		RemoteOpsEnabled: true,
		MinAgentVersion:  "0.11.0",
		Update:           config.AgentUpdateConfig{DesiredVersion: "0.12.0", BatchSize: 3, AutoConverge: true},
	}}
	cfgOnly := NewAgentUpdateService(env.q, env.cmdSvc, env.mgr, cfg, nil, nil)
	_, err = cfgOnly.SetPolicy(ctx, config.AgentUpdatePolicy{BatchSize: 1})
	require.ErrorIs(t, err, ErrAgentUpdateSettingsUnavailable)
	eff := cfgOnly.EffectivePolicy()
	require.Equal(t, "v0.12.0", eff.DesiredVersion)
	require.Equal(t, "v0.11.0", eff.MinAgentVersion)
	require.Equal(t, 3, eff.BatchSize)
	require.True(t, eff.AutoConverge)

	// Nil manager -> manifest unavailable.
	noneSvc := NewAgentUpdateService(env.q, env.cmdSvc, nil, &config.Config{}, env.settings, nil)
	require.Nil(t, noneSvc.Manifest())
	require.False(t, noneSvc.ManifestState().Available)
	require.NotEmpty(t, noneSvc.ManifestState().Error)
	_, _, err = noneSvc.OpenArtifact("linux", "amd64")
	require.ErrorIs(t, err, ErrAgentManifestUnavailable)
}

func TestAgentUpdateService_UpgradeAndRollback(t *testing.T) {
	ctx := context.Background()
	env := newAgentUpdateTestEnv(t, true, 10)
	registerUpdateAgent(t, env.cmdSvc, "agent-1", capableAgentMeta("v0.11.0"))

	row, err := env.svc.Upgrade(ctx, "agent-1")
	require.NoError(t, err)
	require.Equal(t, "agent-1", row.AgentID)
	require.Equal(t, "agent-update", row.Command)
	require.Equal(t, "pending", row.Status)

	var payload map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(row.Payload), &payload))
	require.Equal(t, "v0.12.0", payload["version"])
	require.Equal(t, "linux", payload["os"])
	require.Equal(t, "amd64", payload["arch"])
	require.Equal(t, "mibee-agent-linux-amd64.bin", payload["filename"])
	require.Equal(t, hex.EncodeToString(sha256Sum(env.artifact)), payload["sha256"])
	require.EqualValues(t, len(env.artifact), payload["size"])
	require.Equal(t, "none", payload["compression"])
	require.Equal(t, "/api/v1/agents/update/artifacts/linux/amd64", payload["download_path"])

	// One in-flight update/rollback per agent.
	_, err = env.svc.Upgrade(ctx, "agent-1")
	require.ErrorIs(t, err, ErrAgentUpdateInProgress)
	_, err = env.svc.Rollback(ctx, "agent-1")
	require.ErrorIs(t, err, ErrAgentUpdateInProgress)

	// Complete the update; rollback then enqueues and references current version.
	require.NoError(t, env.cmdSvc.Complete(ctx, row.ID, "done", "{}"))
	rb, err := env.svc.Rollback(ctx, "agent-1")
	require.NoError(t, err)
	require.Equal(t, "agent-rollback", rb.Command)
	var rbPayload map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(rb.Payload), &rbPayload))
	require.Equal(t, "v0.11.0", rbPayload["from_version"])
	require.NoError(t, env.cmdSvc.Complete(ctx, rb.ID, "done", "{}"))

	// Already current.
	registerUpdateAgent(t, env.cmdSvc, "current", capableAgentMeta("v0.12.0"))
	_, err = env.svc.Upgrade(ctx, "current")
	require.ErrorIs(t, err, ErrAgentAlreadyCurrent)

	// Non-writable/package-managed agents are refused with the reason.
	incap := capableAgentMeta("v0.11.0")
	incap.UpdateCapable = false
	incap.UpdateReason = "managed by the system package manager; upgrade with apt/dnf"
	registerUpdateAgent(t, env.cmdSvc, "package", incap)
	for _, err := range []error{errOnly(env.svc.Upgrade(ctx, "package")), errOnly(env.svc.Rollback(ctx, "package"))} {
		require.ErrorIs(t, err, ErrAgentCannotUpdate)
		require.Contains(t, err.Error(), "package manager")
	}

	// Missing command capability refused.
	noCmds := capableAgentMeta("v0.11.0")
	noCmds.SupportedCommands = []string{"scan", "probe"}
	registerUpdateAgent(t, env.cmdSvc, "nocmd", noCmds)
	_, err = env.svc.Upgrade(ctx, "nocmd")
	require.ErrorIs(t, err, ErrAgentCannotUpdate)
	require.Contains(t, err.Error(), "does not advertise agent-update")
	_, err = env.svc.Rollback(ctx, "nocmd")
	require.ErrorIs(t, err, ErrAgentCannotUpdate)
	require.Contains(t, err.Error(), "does not advertise agent-rollback")

	// Missing artifact for platform refused.
	arm := capableAgentMeta("v0.11.0")
	arm.Arch = "arm64"
	registerUpdateAgent(t, env.cmdSvc, "arm", arm)
	_, err = env.svc.Upgrade(ctx, "arm")
	require.ErrorIs(t, err, ErrAgentCannotUpdate)
	require.Contains(t, err.Error(), "no artifact")

	_, err = env.svc.Upgrade(ctx, "missing-agent")
	require.ErrorIs(t, err, ErrAgentNotFound)
	_, err = env.svc.Upgrade(ctx, " ")
	require.ErrorIs(t, err, ErrAgentIDRequired)
	_, err = env.svc.Rollback(ctx, "missing-agent")
	require.ErrorIs(t, err, ErrAgentNotFound)

	// Remote ops disabled refuses manual update/rollback.
	offEnv := newAgentUpdateTestEnv(t, false, 10)
	registerUpdateAgent(t, offEnv.cmdSvc, "agent-1", capableAgentMeta("v0.11.0"))
	_, err = offEnv.svc.Upgrade(ctx, "agent-1")
	require.ErrorIs(t, err, ErrRemoteOpsDisabled)
	_, err = offEnv.svc.Rollback(ctx, "agent-1")
	require.ErrorIs(t, err, ErrRemoteOpsDisabled)

	// No active manifest refuses upgrade.
	emptyMgr, err := agentupdate.NewManager(agentupdate.Options{
		PublicKeys: []string{base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))},
		Embedded:   fstest.MapFS{},
	})
	require.NoError(t, err)
	cfg := &config.Config{AgentFleet: config.AgentFleetConfig{RemoteOpsEnabled: true}}
	noManifest := NewAgentUpdateService(env.q, env.cmdSvc, emptyMgr, cfg, env.settings, nil)
	registerUpdateAgent(t, env.cmdSvc, "no-manifest", capableAgentMeta("v0.11.0"))
	_, err = noManifest.Upgrade(ctx, "no-manifest")
	require.ErrorIs(t, err, ErrAgentManifestUnavailable)
}

func sha256Sum(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

func errOnly(_ interface{}, err error) error { return err }

func TestAgentUpdateService_Reconcile(t *testing.T) {
	ctx := context.Background()
	env := newAgentUpdateTestEnv(t, true, 240)

	registerUpdateAgent(t, env.cmdSvc, "old-1", capableAgentMeta("v0.11.0"))
	registerUpdateAgent(t, env.cmdSvc, "old-2", capableAgentMeta("mibee-agent-rs/0.11.0"))
	registerUpdateAgent(t, env.cmdSvc, "current", capableAgentMeta("v0.12.0"))
	// Offline agent (last report 5 hours ago; threshold 240m).
	registerUpdateAgent(t, env.cmdSvc, "offline", capableAgentMeta("v0.11.0"))
	_, err := env.conn.Exec("UPDATE agent_status SET last_report_at = ? WHERE agent_id = 'offline'",
		time.Now().UTC().Add(-5*time.Hour).Format(time.RFC3339))
	require.NoError(t, err)
	// Not update capable.
	incap := capableAgentMeta("v0.11.0")
	incap.UpdateCapable = false
	registerUpdateAgent(t, env.cmdSvc, "package", incap)
	// Capable but no update command advertised.
	noCmd := capableAgentMeta("v0.11.0")
	noCmd.SupportedCommands = []string{"scan"}
	registerUpdateAgent(t, env.cmdSvc, "nocmd", noCmd)
	// No artifact for this arch.
	arm := capableAgentMeta("v0.11.0")
	arm.Arch = "arm64"
	registerUpdateAgent(t, env.cmdSvc, "arm", arm)

	// Auto-converge off -> no-op.
	res, err := env.svc.Reconcile(ctx)
	require.NoError(t, err)
	require.Zero(t, res.Queued)

	_, err = env.svc.SetPolicy(ctx, config.AgentUpdatePolicy{
		DesiredVersion: "v0.12.0", BatchSize: 1, AutoConverge: true,
	})
	require.NoError(t, err)

	res, err = env.svc.Reconcile(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, res.Queued)
	require.Equal(t, 1, res.InFlight)
	inFlight, err := env.q.ListInFlightAgentUpdateCommands(ctx)
	require.NoError(t, err)
	require.Len(t, inFlight, 1)
	firstAgent := inFlight[0].AgentID
	require.Contains(t, []string{"old-1", "old-2"}, firstAgent)

	// Batch cap reached -> second pass queues nothing.
	res, err = env.svc.Reconcile(ctx)
	require.NoError(t, err)
	require.Zero(t, res.Queued)
	require.Equal(t, 1, res.InFlight)

	// Raising batch size lets the second outdated agent queue.
	_, err = env.svc.SetPolicy(ctx, config.AgentUpdatePolicy{
		DesiredVersion: "v0.12.0", BatchSize: 2, AutoConverge: true,
	})
	require.NoError(t, err)
	res, err = env.svc.Reconcile(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, res.Queued)
	require.Equal(t, 2, res.InFlight)
	inFlight, err = env.q.ListInFlightAgentUpdateCommands(ctx)
	require.NoError(t, err)
	require.Len(t, inFlight, 2)
	seen := map[string]bool{}
	for _, c := range inFlight {
		seen[c.AgentID] = true
	}
	require.True(t, seen["old-1"] && seen["old-2"])

	// Failed commands enter a cooldown: no immediate retry.
	for _, c := range inFlight {
		require.NoError(t, env.cmdSvc.Complete(ctx, c.ID, "failed", "boom"))
	}
	res, err = env.svc.Reconcile(ctx)
	require.NoError(t, err)
	require.Zero(t, res.Queued)
	require.Zero(t, res.InFlight)

	// After the 30m cooldown retry resumes (offline threshold 240m keeps them online).
	base := time.Now().UTC()
	env.svc.SetClock(func() time.Time { return base.Add(31 * time.Minute) })
	res, err = env.svc.Reconcile(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, res.Queued)
	require.Equal(t, 2, res.InFlight)

	ov := env.svc.Overview()
	require.Equal(t, 2, ov.Reconciler.LastQueued)
	require.Equal(t, 2, ov.Reconciler.InFlight)
	require.NotEmpty(t, ov.Reconciler.LastRunAt)
	env.svc.SetClock(nil) // reset to time.Now

	// Invalid persisted overlay (desired mismatch with manifest) surfaces.
	require.NoError(t, env.settings.Set(ctx, SettingAgentFleetUpdatePolicy, config.AgentUpdatePolicy{
		DesiredVersion: "v0.11.0", BatchSize: 1, AutoConverge: true,
	}))
	_, err = env.svc.Reconcile(ctx)
	require.ErrorIs(t, err, ErrAgentUpdatePolicyInvalid)
	ov = env.svc.Overview()
	require.Contains(t, ov.Reconciler.LastError, "does not match")

	// Remote ops disabled -> reconcile returns ErrRemoteOpsDisabled.
	offEnv := newAgentUpdateTestEnv(t, false, 10)
	_, err = offEnv.svc.SetPolicy(ctx, config.AgentUpdatePolicy{
		DesiredVersion: "v0.12.0", BatchSize: 1, AutoConverge: true,
	})
	require.NoError(t, err)
	_, err = offEnv.svc.Reconcile(ctx)
	require.ErrorIs(t, err, ErrRemoteOpsDisabled)
}

func TestAgentUpdateService_FleetStatusAndArtifacts(t *testing.T) {
	ctx := context.Background()
	env := newAgentUpdateTestEnv(t, true, 10)

	registerUpdateAgent(t, env.cmdSvc, "current", capableAgentMeta("v0.12.0"))
	registerUpdateAgent(t, env.cmdSvc, "old", capableAgentMeta("mibee-agent-rs/0.11.0"))
	registerUpdateAgent(t, env.cmdSvc, "ahead", capableAgentMeta("v0.13.0"))
	registerUpdateAgent(t, env.cmdSvc, "dev", capableAgentMeta("dev"))

	_, err := env.svc.SetPolicy(ctx, config.AgentUpdatePolicy{
		DesiredVersion: "v0.12.0", MinAgentVersion: "v0.11.0", BatchSize: 1,
	})
	require.NoError(t, err)
	_, err = env.svc.Upgrade(ctx, "old")
	require.NoError(t, err)

	envl, err := env.svc.FleetStatus(ctx)
	require.NoError(t, err)
	require.Equal(t, 4, envl.Total)
	require.True(t, envl.RemoteOpsEnabled)
	require.Equal(t, "v0.12.0", envl.Policy.DesiredVersion)
	require.Equal(t, "v0.11.0", envl.Policy.MinAgentVersion)
	require.True(t, envl.Manifest.Available)
	require.Equal(t, "v0.12.0", envl.Manifest.Version)

	byID := map[string]FleetAgentStatus{}
	for _, a := range envl.Agents {
		byID[a.AgentID] = a
	}
	require.Equal(t, "current", byID["current"].VersionState)
	require.Equal(t, "v0.12.0", byID["current"].VersionNormalized)
	require.True(t, byID["current"].MinVersionOK)
	require.True(t, byID["current"].UpdateCapable)

	old := byID["old"]
	require.Equal(t, "outdated", old.VersionState)
	require.Equal(t, "v0.11.0", old.VersionNormalized)
	require.True(t, old.MinVersionOK)
	require.True(t, old.UpdateInFlight)
	require.Equal(t, "linux", old.OS)
	require.Equal(t, "amd64", old.Arch)
	require.Equal(t, "binary", old.InstallMode)

	require.Equal(t, "ahead", byID["ahead"].VersionState)
	require.True(t, byID["ahead"].MinVersionOK)
	require.Equal(t, "unknown", byID["dev"].VersionState)
	require.False(t, byID["dev"].MinVersionOK)

	art, rc, err := env.svc.OpenArtifact("linux", "amd64")
	require.NoError(t, err)
	require.Equal(t, "mibee-agent-linux-amd64.bin", art.Filename)
	buf := new(bytes.Buffer)
	_, err = buf.ReadFrom(rc)
	require.NoError(t, err)
	require.NoError(t, rc.Close())
	require.Equal(t, env.artifact, buf.Bytes())

	_, _, err = env.svc.OpenArtifact("plan9", "mips")
	require.ErrorIs(t, err, ErrAgentArtifactNotFound)
}
