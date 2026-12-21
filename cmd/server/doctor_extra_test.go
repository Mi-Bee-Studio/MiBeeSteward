// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/dbopen"
)

// TestDoctor_EnvironmentBranches drives the doctor checks that depend on the
// surrounding machine: an occupied port, a write timeout below the scanner
// floor, eBPF asked for in a default build, a reachable center, a legacy .db
// backup, an unreachable center, and a database path that cannot be opened.
func TestDoctor_EnvironmentBranches(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/health" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("{\"status\":\"ok\"}"))
	}))
	defer srv.Close()

	dir := t.TempDir()
	backupDir := filepath.Join(dir, "data", "backups")
	require.NoError(t, os.MkdirAll(backupDir, 0o755))
	bdb, err := dbopen.Open(filepath.Join(backupDir, "legacy.db"), "busy_timeout=2000")
	require.NoError(t, err)
	_, err = bdb.Exec("CREATE TABLE t (id INTEGER PRIMARY KEY)")
	require.NoError(t, err)
	require.NoError(t, bdb.Close())

	cfg := writeCenterConfig(t, dir, "server:\n  port: "+strconv.Itoa(port)+"\n  write_timeout: \"1s\"\nscanner:\n  default_timeout: 60\n  ebpf:\n    enabled: true\ncenter:\n  url: \""+srv.URL+"\"\n")
	_ = doctor([]string{"-config", cfg})

	// Unparseable write timeout + unreachable center.
	dir2 := t.TempDir()
	cfg2 := writeCenterConfig(t, dir2, "server:\n  write_timeout: \"bogus\"\ncenter:\n  url: \"http://127.0.0.1:1\"\n")
	_ = doctor([]string{"-config", cfg2})

	// The database path is a directory: open fails fast with a fail exit.
	dir3 := t.TempDir()
	badDB := filepath.Join(dir3, "data")
	require.NoError(t, os.MkdirAll(badDB, 0o755))
	cfg3 := filepath.Join(dir3, "config.yaml")
	require.NoError(t, os.WriteFile(cfg3, []byte("server:\n  port: 0\nauth:\n  jwt_secret: \"this-is-a-long-enough-jwt-secret-value!!\"\ndatabase:\n  sqlite:\n    path: \""+filepath.ToSlash(badDB)+"\"\n"), 0o600))
	require.Equal(t, doctorFailExit, doctor([]string{"-config", cfg3}))
}
