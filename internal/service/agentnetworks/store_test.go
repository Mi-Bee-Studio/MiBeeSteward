// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.

package agentnetworks_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/service/agentnetworks"
	"mibee-steward/internal/testutil"
)

func setup(t *testing.T) (*sql.DB, *agentnetworks.Store) {
	t.Helper()
	db, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	require.NoError(t, agentnetworks.EnsureSchema(context.Background(), db))
	_, err = db.Exec(`INSERT INTO networks (id, name, cidr) VALUES (1, 'lan-62', '192.168.62.0/24'), (2, 'lan-63', '192.168.63.0/24'), (3, 'dmz', '192.168.0.0/16')`)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO agent_tokens (id, agent_id, token_hash, network_id) VALUES (7, 'agent-multi', 'h7', 1)`)
	require.NoError(t, err)
	return db, agentnetworks.NewStore(db)
}

func TestSetAndListForToken(t *testing.T) {
	_, store := setup(t)
	ctx := context.Background()
	require.NoError(t, store.SetForToken(ctx, 7, []int64{1, 3, 1}))
	grants, err := store.ListForToken(ctx, 7)
	require.NoError(t, err)
	require.Len(t, grants, 2, "duplicates must be deduplicated")
	require.Equal(t, int64(1), grants[0].NetworkID)
	require.Equal(t, int64(3), grants[1].NetworkID)

	all, err := store.ListAll(ctx)
	require.NoError(t, err)
	require.Equal(t, []int64{1, 3}, all[7])

	// Replacement clears old grants.
	require.NoError(t, store.SetForToken(ctx, 7, []int64{2}))
	grants, err = store.ListForToken(ctx, 7)
	require.NoError(t, err)
	require.Len(t, grants, 1)
	require.Equal(t, int64(2), grants[0].NetworkID)

	require.ErrorIs(t, store.SetForToken(ctx, 7, []int64{999}), agentnetworks.ErrNetworkNotFound)
	require.ErrorIs(t, store.SetForToken(ctx, 999, []int64{1}), sql.ErrNoRows)
}

func TestResolveByCIDR_LongestPrefixAndFallback(t *testing.T) {
	_, store := setup(t)
	ctx := context.Background()
	require.NoError(t, store.SetForToken(ctx, 7, []int64{1, 2, 3}))

	// /24 wins over /16 for lan-62/lan-63, /16 catches the rest.
	nid, err := store.ResolveHostNetwork(ctx, 7, 1, "192.168.62.10")
	require.NoError(t, err)
	require.Equal(t, int64(1), nid)
	nid, err = store.ResolveHostNetwork(ctx, 7, 1, "192.168.63.22")
	require.NoError(t, err)
	require.Equal(t, int64(2), nid)
	nid, err = store.ResolveHostNetwork(ctx, 7, 1, "192.168.9.5")
	require.NoError(t, err)
	require.Equal(t, int64(3), nid)
	// Unknown IP falls back to the token's primary network.
	nid, err = store.ResolveHostNetwork(ctx, 7, 1, "10.0.0.1")
	require.NoError(t, err)
	require.Equal(t, int64(1), nid)
}

func TestStoreEdgeCases(t *testing.T) {
	db, store := setup(t)
	ctx := context.Background()

	n, err := store.ExistsToken(ctx, 7)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	n, err = store.ExistsToken(ctx, 999)
	require.NoError(t, err)
	require.Equal(t, 0, n)
	id, err := store.TokenIDForAgent(ctx, "agent-multi")
	require.NoError(t, err)
	require.Equal(t, int64(7), id)
	_, err = store.TokenIDForAgent(ctx, "unknown")
	require.Error(t, err)

	require.ErrorContains(t, store.SetForToken(ctx, 7, []int64{0}), "positive integers")

	grants := []agentnetworks.Grant{
		{NetworkID: 1, CIDR: "not-a-cidr"},
		{NetworkID: 2, CIDR: ""},
		{NetworkID: 3, CIDR: "10.0.0.0/24"},
	}
	require.Equal(t, int64(99), agentnetworks.ResolveByCIDR(grants, 99, "invalid-ip"))
	require.Equal(t, int64(99), agentnetworks.ResolveByCIDR(grants, 99, "192.168.1.1"))
	require.Equal(t, int64(3), agentnetworks.ResolveByCIDR(grants, 99, "10.0.0.5"))
	grants = append(grants, agentnetworks.Grant{NetworkID: 4, CIDR: "10.0.0.5/32"})
	require.Equal(t, int64(4), agentnetworks.ResolveByCIDR(grants, 99, "10.0.0.5"))
	parts := agentnetworks.PartitionHosts(grants, 99, []string{"10.0.0.5", "192.168.1.1", "10.0.0.6"})
	require.Equal(t, []int{0}, parts[4])
	require.Equal(t, []int{1}, parts[99])
	require.Equal(t, []int{2}, parts[3])
	require.Equal(t, []int64{3, 4, 99}, agentnetworks.SortedKeys(parts))

	require.NoError(t, store.SetForToken(ctx, 7, nil))
	got, err := store.ResolveHostNetwork(ctx, 7, 1, "192.168.63.10")
	require.NoError(t, err)
	require.Equal(t, int64(1), got)
	_ = db
}
