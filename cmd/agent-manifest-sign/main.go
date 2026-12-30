// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

// Command agent-manifest-sign signs an agent release manifest with an Ed25519
// key (base64 32-byte seed or 64-byte private key in
// MIBEE_AGENT_MANIFEST_SIGNING_KEY) and can print the derived public key for
// release pipeline injection.
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"mibee-steward/internal/agentupdate"
)

func main() {
	var (
		inPath   = flag.String("in", "", "manifest JSON input path (default stdin)")
		outPath  = flag.String("out", "", "envelope JSON output path (default stdout)")
		keyID    = flag.String("key-id", "", "optional key id (default derived from public key)")
		printPub = flag.Bool("print-public-key", false, "print base64 public key derived from the signing key and exit")
	)
	flag.Parse()

	secret := strings.TrimSpace(os.Getenv("MIBEE_AGENT_MANIFEST_SIGNING_KEY"))
	if secret == "" {
		fmt.Fprintln(os.Stderr, "agent-manifest-sign: MIBEE_AGENT_MANIFEST_SIGNING_KEY is required")
		os.Exit(2)
	}
	priv, err := agentupdate.ParsePrivateKey(secret)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agent-manifest-sign: %v\n", err)
		os.Exit(2)
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		fmt.Fprintln(os.Stderr, "agent-manifest-sign: unexpected public key type")
		os.Exit(2)
	}
	if *printPub {
		fmt.Println(base64.StdEncoding.EncodeToString(pub))
		return
	}

	var raw []byte
	if *inPath == "" {
		raw, err = io.ReadAll(os.Stdin)
	} else {
		raw, err = os.ReadFile(*inPath)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "agent-manifest-sign: read manifest: %v\n", err)
		os.Exit(1)
	}
	var manifest agentupdate.Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		fmt.Fprintf(os.Stderr, "agent-manifest-sign: parse manifest: %v\n", err)
		os.Exit(1)
	}
	env, err := agentupdate.SignManifest(manifest, priv, *keyID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agent-manifest-sign: sign manifest: %v\n", err)
		os.Exit(1)
	}
	if *outPath == "" {
		_, _ = os.Stdout.Write(env)
		_, _ = os.Stdout.Write([]byte("\n"))
		return
	}
	if err := os.WriteFile(*outPath, append(env, '\n'), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "agent-manifest-sign: write envelope: %v\n", err)
		os.Exit(1)
	}
}
