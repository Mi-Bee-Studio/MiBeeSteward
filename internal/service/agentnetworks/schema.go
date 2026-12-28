// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

// Package agentnetworks implements general multi-network ownership for a
// single discovery agent: one token can be declaratively granted several
// networks, and reported hosts are attributed to the most specific granted
// CIDR. Additive schema (no SchemaVersion bump), single-network backward
// compatible.
package agentnetworks

import (
	"context"
	"database/sql"
	"fmt"
)

const schemaSQL = `
CREATE TABLE IF NOT EXISTS agent_token_networks (
    token_id INTEGER NOT NULL REFERENCES agent_tokens(id) ON DELETE CASCADE,
    network_id INTEGER NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    PRIMARY KEY (token_id, network_id)
);
CREATE INDEX IF NOT EXISTS idx_agent_token_networks_network ON agent_token_networks(network_id);
`

// EnsureSchema installs the additive multi-network grant table on both fresh
// and existing databases (matching internal/wake's additive schema posture).
func EnsureSchema(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, schemaSQL); err != nil {
		return fmt.Errorf("install agent_token_networks: %w", err)
	}
	return nil
}
