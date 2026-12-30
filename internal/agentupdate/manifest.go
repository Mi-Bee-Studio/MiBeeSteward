// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

// Package agentupdate implements the signed agent release manifest, artifact
// store and baseline/upstream resolution used by center-driven agent updates.
package agentupdate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"mibee-steward/internal/version"
)

const (
	// ManifestSchema is the manifest/envelope schema version this build accepts.
	ManifestSchema = 1
	// DefaultKeyID is derived from the public key when no explicit id is given.
	// BuildKeyID exposes the same derivation for tooling/tests.
)

// Artifact describes one platform-specific compressed agent binary.
type Artifact struct {
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	Filename    string `json:"filename"`
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	Compression string `json:"compression,omitempty"` // "gzip" or "none" (empty = none)
	// URL is the upstream download location. Baseline/cached manifests may
	// omit it because the artifact already lives in the embedded/cache store.
	URL string `json:"url,omitempty"`
}

// Manifest is the signed payload describing the latest agent release.
type Manifest struct {
	Schema     int        `json:"schema"`
	Version    string     `json:"version"`
	ReleasedAt string     `json:"released_at,omitempty"`
	Notes      string     `json:"notes,omitempty"`
	Artifacts  []Artifact `json:"artifacts"`
}

// Envelope is the signed wrapper. Payload holds the exact manifest JSON bytes
// (base64) and Signature holds the Ed25519 signature over those bytes
// (base64), avoiding canonicalization ambiguity.
type Envelope struct {
	Schema    int    `json:"schema"`
	KeyID     string `json:"key_id,omitempty"`
	Payload   string `json:"payload,omitempty"`
	Signature string `json:"signature,omitempty"`
}

// Validate normalizes and checks a manifest. It rejects malformed versions,
// artifact coordinates/hashes/sizes and unsupported compression modes.
func (m *Manifest) Validate() error {
	if m.Schema == 0 {
		m.Schema = ManifestSchema
	}
	if m.Schema != ManifestSchema {
		return fmt.Errorf("unsupported manifest schema %d", m.Schema)
	}
	m.Version = strings.TrimSpace(m.Version)
	if !version.Valid(m.Version) {
		return fmt.Errorf("manifest version %q is not a valid semantic version", m.Version)
	}
	m.Version = version.Normalize(m.Version)
	if len(m.Artifacts) == 0 {
		return errors.New("manifest has no artifacts")
	}
	seen := map[string]bool{}
	for i := range m.Artifacts {
		a := &m.Artifacts[i]
		a.OS = strings.ToLower(strings.TrimSpace(a.OS))
		a.Arch = strings.ToLower(strings.TrimSpace(a.Arch))
		a.Filename = strings.TrimSpace(a.Filename)
		a.SHA256 = strings.ToLower(strings.TrimSpace(a.SHA256))
		a.Compression = strings.ToLower(strings.TrimSpace(a.Compression))
		a.URL = strings.TrimSpace(a.URL)
		if a.OS == "" || a.Arch == "" {
			return fmt.Errorf("artifact %d: os and arch are required", i)
		}
		if err := validateFilename(a.Filename); err != nil {
			return fmt.Errorf("artifact %s/%s: %w", a.OS, a.Arch, err)
		}
		if len(a.SHA256) != 64 {
			return fmt.Errorf("artifact %s/%s: sha256 must be 64 hex characters", a.OS, a.Arch)
		}
		if _, err := hex.DecodeString(a.SHA256); err != nil {
			return fmt.Errorf("artifact %s/%s: invalid sha256: %v", a.OS, a.Arch, err)
		}
		if a.Size <= 0 {
			return fmt.Errorf("artifact %s/%s: size must be positive", a.OS, a.Arch)
		}
		switch a.Compression {
		case "", "none", "gzip":
		default:
			return fmt.Errorf("artifact %s/%s: unsupported compression %q", a.OS, a.Arch, a.Compression)
		}
		key := a.OS + "/" + a.Arch
		if seen[key] {
			return fmt.Errorf("duplicate artifact for %s", key)
		}
		seen[key] = true
	}
	return nil
}

func validateFilename(name string) error {
	if name == "" || name == "." || name == ".." {
		return errors.New("filename is required")
	}
	if strings.ContainsAny(name, "/\\") || strings.ContainsRune(name, 0) {
		return fmt.Errorf("filename %q must be a plain basename", name)
	}
	return nil
}

// BuildKeyID returns a short stable identifier for a public key.
func BuildKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// SignManifest marshals m (after validation), signs the payload bytes and
// returns the JSON envelope. keyID is optional; when empty it is derived from
// the public key.
func SignManifest(m Manifest, priv ed25519.PrivateKey, keyID string) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("ed25519 private key must be 64 bytes")
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("unexpected ed25519 public key type")
	}
	if keyID == "" {
		keyID = BuildKeyID(pub)
	}
	sig := ed25519.Sign(priv, payload)
	env := Envelope{
		Schema:    ManifestSchema,
		KeyID:     keyID,
		Payload:   base64.StdEncoding.EncodeToString(payload),
		Signature: base64.StdEncoding.EncodeToString(sig),
	}
	return json.MarshalIndent(env, "", "  ")
}

// VerifyEnvelope parses raw envelope JSON, verifies its Ed25519 signature
// against any trusted key and returns the validated manifest.
func VerifyEnvelope(raw []byte, keys []ed25519.PublicKey) (*Manifest, error) {
	if len(keys) == 0 {
		return nil, errors.New("no trusted manifest signing keys configured")
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("manifest envelope is not valid JSON: %w", err)
	}
	if env.Schema != 0 && env.Schema != ManifestSchema {
		return nil, fmt.Errorf("unsupported envelope schema %d", env.Schema)
	}
	if strings.TrimSpace(env.Payload) == "" || strings.TrimSpace(env.Signature) == "" {
		return nil, errors.New("manifest envelope is unsigned (missing payload or signature)")
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("manifest payload is not valid base64: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil {
		return nil, fmt.Errorf("manifest signature is not valid base64: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("manifest signature has invalid length %d", len(sig))
	}
	verified := false
	for _, key := range keys {
		if len(key) != ed25519.PublicKeySize {
			continue
		}
		if ed25519.Verify(key, payload, sig) {
			verified = true
			break
		}
	}
	if !verified {
		return nil, errors.New("manifest signature verification failed: no trusted key matches")
	}
	var m Manifest
	if err := json.Unmarshal(payload, &m); err != nil {
		return nil, fmt.Errorf("manifest payload is not valid JSON: %w", err)
	}
	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("manifest invalid: %w", err)
	}
	return &m, nil
}

// ParsePublicKeys decodes raw base64 32-byte Ed25519 public keys. Empty/blank
// entries are ignored.
func ParsePublicKeys(encoded []string) ([]ed25519.PublicKey, error) {
	out := make([]ed25519.PublicKey, 0, len(encoded))
	seen := map[string]bool{}
	for _, entry := range encoded {
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("manifest public key is not valid base64: %w", err)
		}
		if len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("manifest public key must decode to %d bytes (got %d)", ed25519.PublicKeySize, len(raw))
		}
		key := ed25519.PublicKey(raw)
		id := BuildKeyID(key)
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, key)
	}
	return out, nil
}

// ParsePrivateKey accepts either a 32-byte base64 seed or a 64-byte base64
// private key (used by release tooling/tests).
func ParsePrivateKey(encoded string) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, fmt.Errorf("manifest signing key is not valid base64: %w", err)
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	default:
		return nil, fmt.Errorf("manifest signing key must decode to %d or %d bytes (got %d)", ed25519.SeedSize, ed25519.PrivateKeySize, len(raw))
	}
}

// LookupArtifact finds the artifact for os/arch in the manifest.
func (m *Manifest) LookupArtifact(osName, arch string) (Artifact, bool) {
	if m == nil {
		return Artifact{}, false
	}
	osName = strings.ToLower(strings.TrimSpace(osName))
	arch = strings.ToLower(strings.TrimSpace(arch))
	for _, a := range m.Artifacts {
		if strings.EqualFold(a.OS, osName) && strings.EqualFold(a.Arch, arch) {
			return a, true
		}
	}
	return Artifact{}, false
}

// SafeArtifactPath returns the cache/embedded relative path for an artifact.
func SafeArtifactPath(filename string) (string, error) {
	if err := validateFilename(filename); err != nil {
		return "", err
	}
	return "artifacts/" + filename, nil
}
