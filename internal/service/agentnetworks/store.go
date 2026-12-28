// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. See LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate. See
// LICENSE-COMMERCIAL.md.

package agentnetworks

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"sort"
)

// Grant is one (token, network) authorization with the network's CIDR geometry.
type Grant struct {
	TokenID     int64
	NetworkID   int64
	NetworkName string
	CIDR        string
}

// Store manages agent_token_networks using plain SQL (no sqlc drift).
type Store struct {
	db *sql.DB
}

func NewStore(db *sql.DB) *Store {
	return &Store{db: db}
}

// ListForToken returns all networks granted to a token, with CIDR geometry.
func (s *Store) ListForToken(ctx context.Context, tokenID int64) ([]Grant, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT g.token_id, g.network_id, n.name, coalesce(n.cidr, '')
		 FROM agent_token_networks g JOIN networks n ON n.id = g.network_id
		 WHERE g.token_id = ? ORDER BY g.network_id`, tokenID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Grant{}
	for rows.Next() {
		var g Grant
		if err := rows.Scan(&g.TokenID, &g.NetworkID, &g.NetworkName, &g.CIDR); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// ListAll returns the granted network ids per token id in one read (used to
// enrich GET /api/v1/agents/tokens without N+1 queries).
func (s *Store) ListAll(ctx context.Context) (map[int64][]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT token_id, network_id FROM agent_token_networks ORDER BY token_id, network_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]int64{}
	for rows.Next() {
		var tokenID, networkID int64
		if err := rows.Scan(&tokenID, &networkID); err != nil {
			return nil, err
		}
		out[tokenID] = append(out[tokenID], networkID)
	}
	return out, rows.Err()
}

// TokenIDForAgent resolves the active token row id from the agent_id that
// RequireAgentToken already authenticated.
func (s *Store) TokenIDForAgent(ctx context.Context, agentID string) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx,
		`SELECT id FROM agent_tokens WHERE agent_id = ? AND revoked_at IS NULL`, agentID).Scan(&id)
	return id, err
}

// ExistsToken reports whether the token id exists (one indexed read).
func (s *Store) ExistsToken(ctx context.Context, tokenID int64) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM agent_tokens WHERE id = ?`, tokenID).Scan(&n)
	return n, err
}

// ErrNetworkNotFound is returned by SetForToken when an id is not a registered network.
var ErrNetworkNotFound = fmt.Errorf("network not found")

// SetForToken replaces the granted network set atomically. network_ids may be
// empty (single-network mode using agent_tokens.network_id). Duplicates are
// deduplicated. Every id must exist in networks.
func (s *Store) SetForToken(ctx context.Context, tokenID int64, networkIDs []int64) error {
	uniq := make([]int64, 0, len(networkIDs))
	seen := map[int64]bool{}
	for _, id := range networkIDs {
		if id <= 0 {
			return fmt.Errorf("network_ids must contain positive integers")
		}
		if !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var tokenExists int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM agent_tokens WHERE id = ?`, tokenID).Scan(&tokenExists); err != nil {
		return err
	}
	if tokenExists == 0 {
		return sql.ErrNoRows
	}
	for _, id := range uniq {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM networks WHERE id = ?`, id).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("%w: %d", ErrNetworkNotFound, id)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM agent_token_networks WHERE token_id = ?`, tokenID); err != nil {
		return err
	}
	for _, id := range uniq {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO agent_token_networks (token_id, network_id) VALUES (?, ?)`, tokenID, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ResolveHostNetwork attributes one reported IP to the most specific granted
// CIDR. When no grant matches (or none exist), primaryNetworkID is returned so
// existing single-network agents behave identically.
func (s *Store) ResolveHostNetwork(ctx context.Context, tokenID, primaryNetworkID int64, ip string) (int64, error) {
	grants, err := s.ListForToken(ctx, tokenID)
	if err != nil {
		return primaryNetworkID, err
	}
	return ResolveByCIDR(grants, primaryNetworkID, ip), nil
}

// ResolveByCIDR is the pure attribution kernel: longest-prefix match over
// granted CIDRs, falling back to primaryNetworkID.
func ResolveByCIDR(grants []Grant, primaryNetworkID int64, ip string) int64 {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return primaryNetworkID
	}
	bestBits := -1
	bestID := primaryNetworkID
	for _, g := range grants {
		if g.CIDR == "" {
			continue
		}
		_, block, err := net.ParseCIDR(g.CIDR)
		if err != nil || !block.Contains(parsed) {
			continue
		}
		bits, _ := block.Mask.Size()
		if bits > bestBits {
			bestBits = bits
			bestID = g.NetworkID
		}
	}
	return bestID
}

// PartitionHosts groups reported hosts by their resolved network id, preserving
// input order within each group and returning deterministic network order.
func PartitionHosts(grants []Grant, primaryNetworkID int64, ips []string) map[int64][]int {
	out := map[int64][]int{}
	for i, ip := range ips {
		nid := ResolveByCIDR(grants, primaryNetworkID, ip)
		out[nid] = append(out[nid], i)
	}
	return out
}

// SortedKeys returns the keys of a map in ascending order for deterministic
// processing.
func SortedKeys[V any](m map[int64]V) []int64 {
	keys := make([]int64, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	return keys
}
