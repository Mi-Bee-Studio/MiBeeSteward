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
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"mibee-steward/internal/version"
)

// BuiltinPublicKey is a base64 Ed25519 public key injected at release build
// time via -ldflags -X. It trusts the embedded release baseline without
// requiring every deployment to configure a key in YAML.
var BuiltinPublicKey = ""

const (
	// SourceEmbedded means the active manifest came from the compiled baseline.
	SourceEmbedded = "embedded"
	// SourceCache means the active manifest came from the local on-disk cache.
	SourceCache = "cache"
	// SourceUpstream means the active manifest was just fetched upstream.
	SourceUpstream = "upstream"

	maxManifestBytes = 1 << 20   // 1 MiB
	maxArtifactBytes = 512 << 20 // 512 MiB compressed
)

// State is the read-only view of the manifest manager for API responses.
type State struct {
	Available  bool     `json:"available"`
	Version    string   `json:"version,omitempty"`
	Source     string   `json:"source,omitempty"`
	Error      string   `json:"error,omitempty"`
	Notes      string   `json:"notes,omitempty"`
	ReleasedAt string   `json:"released_at,omitempty"`
	Platforms  []string `json:"platforms,omitempty"`
}

// Options configures a Manager.
type Options struct {
	CacheDir    string
	ManifestURL string
	PublicKeys  []string
	// Embedded overrides the compiled baseline (tests use fstest.MapFS).
	Embedded   fs.FS
	HTTPClient *http.Client
}

// Manager resolves, verifies and serves signed agent manifests/artifacts.
type Manager struct {
	cacheDir    string
	manifestURL string
	keys        []ed25519.PublicKey
	embedded    fs.FS
	httpClient  *http.Client

	mu       sync.RWMutex
	manifest *Manifest
	source   string
	lastErr  string
}

// NewManager builds a Manager and loads the best available signed manifest
// from the embedded baseline and the local cache (no network I/O).
func NewManager(opts Options) (*Manager, error) {
	var keySpecs []string
	if strings.TrimSpace(BuiltinPublicKey) != "" {
		keySpecs = append(keySpecs, BuiltinPublicKey)
	}
	keySpecs = append(keySpecs, opts.PublicKeys...)
	keys, err := ParsePublicKeys(keySpecs)
	if err != nil {
		return nil, err
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	embedded := opts.Embedded
	if embedded == nil {
		embedded = defaultEmbeddedFS()
	}
	m := &Manager{
		cacheDir:    strings.TrimSpace(opts.CacheDir),
		manifestURL: strings.TrimSpace(opts.ManifestURL),
		keys:        keys,
		embedded:    embedded,
		httpClient:  client,
	}
	m.loadInitial()
	return m, nil
}

// loadInitial picks the newest verifiable manifest between embedded baseline
// and the local cache. Missing placeholders are not errors.
func (m *Manager) loadInitial() {
	var candidates []struct {
		raw    []byte
		source string
	}
	if data, err := fs.ReadFile(m.embedded, "manifest.json"); err == nil {
		candidates = append(candidates, struct {
			raw    []byte
			source string
		}{data, SourceEmbedded})
	}
	if m.cacheDir != "" {
		if data, err := os.ReadFile(filepath.Join(m.cacheDir, "manifest.json")); err == nil {
			candidates = append(candidates, struct {
				raw    []byte
				source string
			}{data, SourceCache})
		}
	}
	var chosen *Manifest
	var chosenSource string
	var lastErr string
	for _, c := range candidates {
		if isUnsignedPlaceholder(c.raw) {
			continue
		}
		manifest, err := VerifyEnvelope(c.raw, m.keys)
		if err != nil {
			lastErr = err.Error()
			slog.Warn("agent update manifest candidate rejected", "source", c.source, "error", err)
			continue
		}
		if chosen == nil || version.Compare(manifest.Version, chosen.Version) > 0 {
			chosen = manifest
			chosenSource = c.source
		}
	}
	if chosen != nil {
		m.manifest = chosen
		m.source = chosenSource
		m.lastErr = ""
		return
	}
	if lastErr != "" {
		m.lastErr = lastErr
	} else if len(m.keys) == 0 && m.hasCandidate(candidates) {
		m.lastErr = "no trusted manifest signing keys configured"
	}
}

func (m *Manager) hasCandidate(candidates []struct {
	raw    []byte
	source string
}) bool {
	for _, c := range candidates {
		if !isUnsignedPlaceholder(c.raw) {
			return true
		}
	}
	return false
}

func isUnsignedPlaceholder(raw []byte) bool {
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return false
	}
	return strings.TrimSpace(env.Payload) == "" || strings.TrimSpace(env.Signature) == ""
}

// State returns the current manifest availability snapshot.
func (m *Manager) State() State {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := State{Error: m.lastErr}
	if m.manifest != nil {
		st.Available = true
		st.Version = m.manifest.Version
		st.Source = m.source
		st.Notes = m.manifest.Notes
		st.ReleasedAt = m.manifest.ReleasedAt
		st.Platforms = make([]string, 0, len(m.manifest.Artifacts))
		for _, a := range m.manifest.Artifacts {
			st.Platforms = append(st.Platforms, a.OS+"/"+a.Arch)
		}
	}
	return st
}

// Current returns the active manifest (nil when unavailable).
func (m *Manager) Current() *Manifest {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.manifest == nil {
		return nil
	}
	cp := *m.manifest
	cp.Artifacts = append([]Artifact(nil), m.manifest.Artifacts...)
	return &cp
}

// CurrentVersion returns the active manifest version or "".
func (m *Manager) CurrentVersion() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.manifest == nil {
		return ""
	}
	return m.manifest.Version
}

// ArtifactFor returns the artifact matching os/arch in the active manifest.
func (m *Manager) ArtifactFor(osName, arch string) (Artifact, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.manifest == nil {
		return Artifact{}, false
	}
	return m.manifest.LookupArtifact(osName, arch)
}

// OpenArtifact opens the active manifest artifact bytes. Embedded baseline
// artifacts come from the compiled FS; cache/upstream artifacts come from disk.
func (m *Manager) OpenArtifact(a Artifact) (io.ReadCloser, error) {
	rel, err := SafeArtifactPath(a.Filename)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	source := m.source
	m.mu.RUnlock()
	if source == SourceEmbedded {
		f, err := m.embedded.Open(rel)
		if err != nil {
			return nil, fmt.Errorf("embedded artifact %s unavailable: %w", a.Filename, err)
		}
		return f, nil
	}
	if m.cacheDir == "" {
		return nil, errors.New("agent update cache dir is not configured")
	}
	f, err := os.Open(filepath.Join(m.cacheDir, filepath.FromSlash(rel)))
	if err != nil {
		return nil, fmt.Errorf("cached artifact %s unavailable: %w", a.Filename, err)
	}
	return f, nil
}

// Refresh fetches the upstream manifest, verifies its signature, downloads
// and verifies every artifact into the cache and then atomically activates the
// new manifest. On failure the previous manifest remains active.
func (m *Manager) Refresh(ctx context.Context) (State, error) {
	if m.manifestURL == "" {
		return m.State(), errors.New("agent update manifest_url is not configured")
	}
	envRaw, err := m.fetchBytes(ctx, m.manifestURL, maxManifestBytes)
	if err != nil {
		return m.State(), fmt.Errorf("fetch manifest: %w", err)
	}
	manifest, err := VerifyEnvelope(envRaw, m.keys)
	if err != nil {
		return m.State(), err
	}
	if m.cacheDir == "" {
		return m.State(), errors.New("agent update cache dir is not configured")
	}
	artifactsDir := filepath.Join(m.cacheDir, "artifacts")
	if err := os.MkdirAll(artifactsDir, 0o755); err != nil {
		return m.State(), fmt.Errorf("create artifact cache dir: %w", err)
	}
	baseURL, err := url.Parse(m.manifestURL)
	if err != nil {
		return m.State(), fmt.Errorf("invalid manifest_url: %w", err)
	}
	for _, a := range manifest.Artifacts {
		dest := filepath.Join(artifactsDir, a.Filename)
		if cachedArtifactValid(dest, a) {
			continue
		}
		if a.URL == "" {
			return m.State(), fmt.Errorf("artifact %s/%s has no url", a.OS, a.Arch)
		}
		ref, err := url.Parse(a.URL)
		if err != nil {
			return m.State(), fmt.Errorf("artifact %s/%s has invalid url: %w", a.OS, a.Arch, err)
		}
		artifactURL := baseURL.ResolveReference(ref).String()
		if err := m.downloadArtifact(ctx, artifactURL, dest, a); err != nil {
			return m.State(), fmt.Errorf("download artifact %s/%s: %w", a.OS, a.Arch, err)
		}
	}
	if err := writeFileAtomic(filepath.Join(m.cacheDir, "manifest.json"), envRaw, 0o644); err != nil {
		return m.State(), fmt.Errorf("persist manifest cache: %w", err)
	}
	m.mu.Lock()
	m.manifest = manifest
	m.source = SourceUpstream
	m.lastErr = ""
	m.mu.Unlock()
	return m.State(), nil
}

// RefreshLoop periodically refreshes the upstream manifest until ctx ends.
func (m *Manager) RefreshLoop(ctx context.Context, interval time.Duration) {
	if m.manifestURL == "" {
		return
	}
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	// Best-effort initial refresh so a fresh center picks up the upstream
	// release shortly after boot without blocking startup.
	go func() {
		if _, err := m.Refresh(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("agent update manifest refresh failed", "error", err)
		}
	}()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := m.Refresh(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("agent update manifest refresh failed", "error", err)
			}
		}
	}
}

func (m *Manager) fetchBytes(ctx context.Context, target string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("response exceeds %d bytes", limit)
	}
	return raw, nil
}

func cachedArtifactValid(path string, a Artifact) bool {
	st, err := os.Stat(path)
	if err != nil || st.IsDir() || st.Size() != a.Size {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	return strings.EqualFold(hex.EncodeToString(h.Sum(nil)), a.SHA256)
}

func (m *Manager) downloadArtifact(ctx context.Context, sourceURL, dest string, a Artifact) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sourceURL, nil)
	if err != nil {
		return err
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("upstream returned HTTP %d", resp.StatusCode)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".download-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	h := sha256.New()
	written, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, maxArtifactBytes+1))
	if err != nil {
		cleanup()
		return err
	}
	if written > maxArtifactBytes {
		cleanup()
		return fmt.Errorf("artifact exceeds %d bytes", maxArtifactBytes)
	}
	if written != a.Size {
		cleanup()
		return fmt.Errorf("size mismatch: got %d, manifest says %d", written, a.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, a.SHA256) {
		cleanup()
		return fmt.Errorf("sha256 mismatch: got %s, manifest says %s", got, a.SHA256)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(name)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Chmod(name, perm); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}
