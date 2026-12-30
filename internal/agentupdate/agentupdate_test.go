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
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

func testKey(t *testing.T, seed byte) (ed25519.PublicKey, ed25519.PrivateKey, string) {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	return pub, priv, base64.StdEncoding.EncodeToString(pub)
}

func signedEnvelope(t *testing.T, priv ed25519.PrivateKey, version string, artifacts ...Artifact) []byte {
	t.Helper()
	raw, err := SignManifest(Manifest{
		Schema:     ManifestSchema,
		Version:    version,
		ReleasedAt: "2026-12-30T00:00:00Z",
		Notes:      "test release",
		Artifacts:  artifacts,
	}, priv, "")
	require.NoError(t, err)
	return raw
}

func artifactFor(t *testing.T, osName, arch, filename string, data []byte, compression string) Artifact {
	t.Helper()
	sum := sha256.Sum256(data)
	return Artifact{
		OS:          osName,
		Arch:        arch,
		Filename:    filename,
		SHA256:      hex.EncodeToString(sum[:]),
		Size:        int64(len(data)),
		Compression: compression,
	}
}

func mustPub(priv ed25519.PrivateKey) ed25519.PublicKey {
	return priv.Public().(ed25519.PublicKey)
}

func TestManifestSignVerifyAndTamper(t *testing.T) {
	pub, priv, _ := testKey(t, 7)
	_, otherPriv, _ := testKey(t, 9)
	artifact := artifactFor(t, "linux", "amd64", "mibee-agent-linux-amd64.gz", []byte("binary"), "gzip")
	envRaw := signedEnvelope(t, priv, "v0.12.0", artifact)

	var env Envelope
	require.NoError(t, json.Unmarshal(envRaw, &env))
	require.Equal(t, BuildKeyID(pub), env.KeyID)

	manifest, err := VerifyEnvelope(envRaw, []ed25519.PublicKey{pub})
	require.NoError(t, err)
	require.Equal(t, "v0.12.0", manifest.Version)
	require.Len(t, manifest.Artifacts, 1)
	got, ok := manifest.LookupArtifact("LINUX", "AMD64")
	require.True(t, ok)
	require.Equal(t, artifact.SHA256, got.SHA256)

	_, err = VerifyEnvelope(envRaw, []ed25519.PublicKey{mustPub(otherPriv)})
	require.ErrorContains(t, err, "signature verification failed")

	_, err = VerifyEnvelope(envRaw, nil)
	require.ErrorContains(t, err, "no trusted manifest signing keys")

	var tampered Envelope
	require.NoError(t, json.Unmarshal(envRaw, &tampered))
	sig, _ := base64.StdEncoding.DecodeString(tampered.Signature)
	sig[0] ^= 0xff
	tampered.Signature = base64.StdEncoding.EncodeToString(sig)
	badRaw, _ := json.Marshal(tampered)
	_, err = VerifyEnvelope(badRaw, []ed25519.PublicKey{pub})
	require.ErrorContains(t, err, "signature verification failed")

	tampered = Envelope{}
	require.NoError(t, json.Unmarshal(envRaw, &tampered))
	payload, _ := base64.StdEncoding.DecodeString(tampered.Payload)
	payload = bytes.Replace(payload, []byte("v0.12.0"), []byte("v9.99.9"), 1)
	tampered.Payload = base64.StdEncoding.EncodeToString(payload)
	badRaw, _ = json.Marshal(tampered)
	_, err = VerifyEnvelope(badRaw, []ed25519.PublicKey{pub})
	require.ErrorContains(t, err, "signature verification failed")

	unsigned, _ := json.Marshal(Envelope{Schema: ManifestSchema, Payload: env.Payload})
	_, err = VerifyEnvelope(unsigned, []ed25519.PublicKey{pub})
	require.ErrorContains(t, err, "unsigned")
}

func TestManifestValidateRejectsInvalidShapes(t *testing.T) {
	good := func() Manifest {
		return Manifest{
			Version: "v0.12.0",
			Artifacts: []Artifact{{
				OS: "linux", Arch: "amd64", Filename: "agent.gz",
				SHA256: strings.Repeat("a", 64), Size: 10, Compression: "gzip",
			}},
		}
	}

	m := good()
	require.NoError(t, m.Validate())

	m = good()
	m.Schema = 2
	require.ErrorContains(t, m.Validate(), "unsupported manifest schema")

	m = good()
	m.Version = "not-semver"
	require.ErrorContains(t, m.Validate(), "not a valid semantic version")

	m = good()
	m.Artifacts = nil
	require.ErrorContains(t, m.Validate(), "no artifacts")

	cases := []struct {
		name string
		edit func(*Artifact)
		want string
	}{
		{"missing os", func(a *Artifact) { a.OS = "" }, "os and arch are required"},
		{"missing arch", func(a *Artifact) { a.Arch = "" }, "os and arch are required"},
		{"path traversal filename", func(a *Artifact) { a.Filename = "../evil" }, "basename"},
		{"slash filename", func(a *Artifact) { a.Filename = "dir/agent" }, "basename"},
		{"bad sha length", func(a *Artifact) { a.SHA256 = "abc" }, "64 hex"},
		{"bad sha hex", func(a *Artifact) { a.SHA256 = strings.Repeat("z", 64) }, "invalid sha256"},
		{"zero size", func(a *Artifact) { a.Size = 0 }, "size must be positive"},
		{"bad compression", func(a *Artifact) { a.Compression = "xz" }, "unsupported compression"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := good()
			tc.edit(&m.Artifacts[0])
			require.ErrorContains(t, m.Validate(), tc.want)
		})
	}

	m = good()
	m.Artifacts = append(m.Artifacts, m.Artifacts[0])
	require.ErrorContains(t, m.Validate(), "duplicate artifact")

	m = good()
	m.Version = "0.12.0"
	m.Artifacts[0].OS = " LINUX "
	m.Artifacts[0].Arch = " AMD64"
	m.Artifacts[0].SHA256 = strings.ToUpper(strings.Repeat("a", 64))
	require.NoError(t, m.Validate())
	require.Equal(t, "v0.12.0", m.Version)
	require.Equal(t, "linux", m.Artifacts[0].OS)
	require.Equal(t, "amd64", m.Artifacts[0].Arch)
	require.Equal(t, strings.Repeat("a", 64), m.Artifacts[0].SHA256)
}

func TestParseKeysAndArtifactPath(t *testing.T) {
	_, priv, pubB64 := testKey(t, 3)
	seed := priv.Seed()
	fromSeed, err := ParsePrivateKey(base64.StdEncoding.EncodeToString(seed))
	require.NoError(t, err)
	require.Equal(t, priv, fromSeed)
	fromFull, err := ParsePrivateKey(base64.StdEncoding.EncodeToString(priv))
	require.NoError(t, err)
	require.Equal(t, priv, fromFull)
	_, err = ParsePrivateKey("not base64!!")
	require.Error(t, err)
	_, err = ParsePrivateKey(base64.StdEncoding.EncodeToString([]byte("short")))
	require.ErrorContains(t, err, "must decode to")

	keys, err := ParsePublicKeys([]string{"", " " + pubB64 + " ", pubB64})
	require.NoError(t, err)
	require.Len(t, keys, 1)
	require.Equal(t, priv.Public().(ed25519.PublicKey), keys[0])

	_, err = ParsePublicKeys([]string{"not base64!!"})
	require.ErrorContains(t, err, "not valid base64")
	_, err = ParsePublicKeys([]string{base64.StdEncoding.EncodeToString([]byte("short"))})
	require.ErrorContains(t, err, "32 bytes")

	rel, err := SafeArtifactPath("agent.gz")
	require.NoError(t, err)
	require.Equal(t, "artifacts/agent.gz", rel)
	_, err = SafeArtifactPath("../agent.gz")
	require.Error(t, err)
	_, err = SafeArtifactPath("")
	require.Error(t, err)
}

func TestManagerEmbeddedBaselineAndCache(t *testing.T) {
	_, priv, pubB64 := testKey(t, 11)
	v1Data := []byte("agent-v0.11.0")
	v2Data := []byte("agent-v0.12.0")
	v1Art := artifactFor(t, "linux", "amd64", "agent-v1", v1Data, "none")
	v2Art := artifactFor(t, "linux", "amd64", "agent-v2", v2Data, "none")
	rawV1 := signedEnvelope(t, priv, "v0.11.0", v1Art)
	rawV2 := signedEnvelope(t, priv, "v0.12.0", v2Art)

	embedded := fstest.MapFS{
		"manifest.json":      {Data: rawV1},
		"artifacts/agent-v1": {Data: v1Data},
	}
	cacheDir := t.TempDir()
	mgr, err := NewManager(Options{
		CacheDir:   cacheDir,
		PublicKeys: []string{pubB64},
		Embedded:   embedded,
	})
	require.NoError(t, err)
	st := mgr.State()
	require.True(t, st.Available)
	require.Equal(t, "v0.11.0", st.Version)
	require.Equal(t, SourceEmbedded, st.Source)
	require.Equal(t, "test release", st.Notes)
	require.Equal(t, []string{"linux/amd64"}, st.Platforms)
	require.Equal(t, "v0.11.0", mgr.CurrentVersion())

	art, ok := mgr.ArtifactFor("linux", "amd64")
	require.True(t, ok)
	rc, err := mgr.OpenArtifact(art)
	require.NoError(t, err)
	got, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.NoError(t, rc.Close())
	require.Equal(t, v1Data, got)
	_, ok = mgr.ArtifactFor("windows", "amd64")
	require.False(t, ok)

	cur := mgr.Current()
	cur.Version = "mutated"
	require.Equal(t, "v0.11.0", mgr.CurrentVersion())

	require.NoError(t, os.MkdirAll(filepath.Join(cacheDir, "artifacts"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(cacheDir, "manifest.json"), rawV2, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(cacheDir, "artifacts", "agent-v2"), v2Data, 0o644))
	mgr2, err := NewManager(Options{
		CacheDir:   cacheDir,
		PublicKeys: []string{pubB64},
		Embedded:   embedded,
	})
	require.NoError(t, err)
	st = mgr2.State()
	require.True(t, st.Available)
	require.Equal(t, "v0.12.0", st.Version)
	require.Equal(t, SourceCache, st.Source)
	art, ok = mgr2.ArtifactFor("linux", "amd64")
	require.True(t, ok)
	rc, err = mgr2.OpenArtifact(art)
	require.NoError(t, err)
	got, err = io.ReadAll(rc)
	require.NoError(t, err)
	require.NoError(t, rc.Close())
	require.Equal(t, v2Data, got)

	_, otherPriv, _ := testKey(t, 21)
	require.NoError(t, os.WriteFile(filepath.Join(cacheDir, "manifest.json"), signedEnvelope(t, otherPriv, "v9.0.0", v1Art), 0o644))
	mgr3, err := NewManager(Options{
		CacheDir:   cacheDir,
		PublicKeys: []string{pubB64},
		Embedded:   embedded,
	})
	require.NoError(t, err)
	require.Equal(t, "v0.11.0", mgr3.CurrentVersion())
	require.Equal(t, SourceEmbedded, mgr3.State().Source)
}

func TestManagerNoKeysAndPlaceholder(t *testing.T) {
	mgr, err := NewManager(Options{})
	require.NoError(t, err)
	require.False(t, mgr.State().Available)
	require.Empty(t, mgr.State().Error)
	require.Nil(t, mgr.Current())

	_, priv, _ := testKey(t, 5)
	art := artifactFor(t, "linux", "amd64", "agent", []byte("x"), "none")
	embedded := fstest.MapFS{"manifest.json": {Data: signedEnvelope(t, priv, "v0.12.0", art)}}
	mgr, err = NewManager(Options{Embedded: embedded})
	require.NoError(t, err)
	st := mgr.State()
	require.False(t, st.Available)
	require.Contains(t, st.Error, "no trusted manifest signing keys")
}
