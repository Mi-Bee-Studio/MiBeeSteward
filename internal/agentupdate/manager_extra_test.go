// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

package agentupdate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
	_ "modernc.org/sqlite"
)

func TestManagerRefreshUpstreamVerifiesAndCaches(t *testing.T) {
	_, priv, pubB64 := testKey(t, 31)
	artifactBytes := []byte("compressed-agent-v0.12.0")
	sum := sha256.Sum256(artifactBytes)
	art := Artifact{
		OS: "linux", Arch: "amd64", Filename: "agent-linux-amd64.gz",
		SHA256: hex.EncodeToString(sum[:]), Size: int64(len(artifactBytes)),
		Compression: "gzip", URL: "/downloads/agent-linux-amd64.gz",
	}
	manifestRaw := signedEnvelope(t, priv, "v0.12.0", art)

	var mu sync.Mutex
	state := struct {
		manifest []byte
		artifact []byte
		status   int
	}{
		manifest: manifestRaw,
		artifact: artifactBytes,
		status:   http.StatusOK,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if state.status != http.StatusOK {
			http.Error(w, "upstream failure", state.status)
			return
		}
		switch r.URL.Path {
		case "/releases/manifest.json":
			w.Write(state.manifest)
		case "/downloads/agent-linux-amd64.gz", "/downloads/agent-new.gz":
			w.Write(state.artifact)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cacheDir := t.TempDir()
	mgr, err := NewManager(Options{
		CacheDir:    cacheDir,
		ManifestURL: srv.URL + "/releases/manifest.json",
		PublicKeys:  []string{pubB64},
		Embedded:    fstest.MapFS{},
		HTTPClient:  srv.Client(),
	})
	require.NoError(t, err)
	require.False(t, mgr.State().Available)

	st, err := mgr.Refresh(context.Background())
	require.NoError(t, err)
	require.True(t, st.Available)
	require.Equal(t, "v0.12.0", st.Version)
	require.Equal(t, SourceUpstream, st.Source)
	require.Equal(t, []string{"linux/amd64"}, st.Platforms)

	cachedRaw, err := os.ReadFile(filepath.Join(cacheDir, "manifest.json"))
	require.NoError(t, err)
	require.Equal(t, manifestRaw, cachedRaw)
	cachedArt, err := os.ReadFile(filepath.Join(cacheDir, "artifacts", "agent-linux-amd64.gz"))
	require.NoError(t, err)
	require.Equal(t, artifactBytes, cachedArt)

	gotArt, ok := mgr.ArtifactFor("linux", "amd64")
	require.True(t, ok)
	rc, err := mgr.OpenArtifact(gotArt)
	require.NoError(t, err)
	got, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.NoError(t, rc.Close())
	require.Equal(t, artifactBytes, got)

	// Cached artifact is reused without re-download even when upstream is down?
	// (Only manifest fetch is needed; artifact check skips download.)
	// New manifest with corrupted artifact fails and keeps the old manifest.
	newArt := artifactFor(t, "linux", "amd64", "agent-new.gz", []byte("new-bytes"), "gzip")
	newArt.URL = "/downloads/agent-new.gz"
	newManifest := signedEnvelope(t, priv, "v0.13.0", newArt)
	mu.Lock()
	state.manifest = newManifest
	state.artifact = []byte("short")
	mu.Unlock()
	_, err = mgr.Refresh(context.Background())
	require.ErrorContains(t, err, "size mismatch")
	require.Equal(t, "v0.12.0", mgr.CurrentVersion())

	// Restore valid artifact bytes -> new manifest activates.
	mu.Lock()
	state.artifact = []byte("new-bytes")
	mu.Unlock()
	st, err = mgr.Refresh(context.Background())
	require.NoError(t, err)
	require.Equal(t, "v0.13.0", st.Version)
	require.Equal(t, SourceUpstream, st.Source)

	// Upstream HTTP failure keeps the current manifest.
	mu.Lock()
	state.status = http.StatusBadGateway
	mu.Unlock()
	_, err = mgr.Refresh(context.Background())
	require.ErrorContains(t, err, "HTTP 502")
	require.Equal(t, "v0.13.0", mgr.CurrentVersion())

	// Invalid JSON manifest fails and keeps the active manifest.
	mu.Lock()
	state.status = http.StatusOK
	state.manifest = []byte("not-json")
	mu.Unlock()
	_, err = mgr.Refresh(context.Background())
	require.ErrorContains(t, err, "not valid JSON")
	require.Equal(t, "v0.13.0", mgr.CurrentVersion())

	// Unsigned/tampered manifest rejected.
	mu.Lock()
	state.manifest = []byte("{\"payload\":\"e30=\"}")
	mu.Unlock()
	_, err = mgr.Refresh(context.Background())
	require.ErrorContains(t, err, "unsigned")
	require.Equal(t, "v0.13.0", mgr.CurrentVersion())
}

func TestManagerRefreshErrors(t *testing.T) {
	_, _, pubB64 := testKey(t, 33)
	mgr, err := NewManager(Options{PublicKeys: []string{pubB64}})
	require.NoError(t, err)
	_, err = mgr.Refresh(context.Background())
	require.ErrorContains(t, err, "manifest_url is not configured")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			http.Error(w, "no", http.StatusInternalServerError)
			return
		}
		w.Write([]byte("{}"))
	}))
	defer srv.Close()

	mgrNoCache, err := NewManager(Options{
		ManifestURL: srv.URL + "/bad",
		PublicKeys:  []string{pubB64},
		HTTPClient:  srv.Client(),
		Embedded:    fstest.MapFS{},
	})
	require.NoError(t, err)
	_, err = mgrNoCache.Refresh(context.Background())
	require.ErrorContains(t, err, "HTTP 500")

	_, priv, pubB64 := testKey(t, 35)
	art := artifactFor(t, "linux", "amd64", "a", []byte("x"), "none")
	raw := signedEnvelope(t, priv, "v0.12.0", art)
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(raw)
	}))
	defer srv2.Close()
	mgr2, err := NewManager(Options{
		ManifestURL: srv2.URL,
		PublicKeys:  []string{pubB64},
		HTTPClient:  srv2.Client(),
		Embedded:    fstest.MapFS{},
	})
	require.NoError(t, err)
	_, err = mgr2.Refresh(context.Background())
	require.ErrorContains(t, err, "cache dir is not configured")
}

func TestEnsureSchemaAddsColumnsIdempotently(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err)
	defer db.Close()
	_, err = db.Exec("CREATE TABLE agent_status (agent_id TEXT PRIMARY KEY, version TEXT NOT NULL DEFAULT '')")
	require.NoError(t, err)
	_, err = db.Exec("INSERT INTO agent_status (agent_id, version) VALUES ('legacy', '0.2.4')")
	require.NoError(t, err)

	require.NoError(t, EnsureSchema(context.Background(), db))
	require.NoError(t, EnsureSchema(context.Background(), db))

	var osName, arch, installMode, updateReason string
	var updateCapable int64
	err = db.QueryRow("SELECT os, arch, install_mode, update_capable, update_reason FROM agent_status WHERE agent_id = 'legacy'").
		Scan(&osName, &arch, &installMode, &updateCapable, &updateReason)
	require.NoError(t, err)
	require.Empty(t, osName)
	require.Empty(t, arch)
	require.Empty(t, installMode)
	require.Zero(t, updateCapable)
	require.Empty(t, updateReason)
}
