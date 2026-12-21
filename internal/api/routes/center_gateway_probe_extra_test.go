// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later. You may use, modify, and redistribute it under
// those terms; see LICENSE for the full text. A commercial license is available
// for use cases the AGPL does not accommodate; see LICENSE-COMMERCIAL.md.

package routes

import (
	"context"
	"database/sql"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/config"
	"mibee-steward/internal/db"
	"mibee-steward/internal/service"
	"mibee-steward/internal/testutil"
)

func gatewayProbeWorld(t *testing.T) (*sql.DB, *db.Queries, *service.SettingsService, *service.AgentCommandService) {
	t.Helper()
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	queries := db.New(conn)
	settings, err := service.NewSettingsService(conn)
	require.NoError(t, err)
	return conn, queries, settings, service.NewAgentCommandService(queries, false, false)
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func firstLocalIPv4(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	require.NoError(t, err)
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() {
			return ipn.IP.String()
		}
	}
	t.Skip("no non-loopback IPv4 interface")
	return ""
}

// fakeRouteSTUNServer answers Binding Requests with a fixed mapped port. Two
// servers with the same port model EIM; different ports model EDM.
func fakeRouteSTUNServer(t *testing.T, bindIP string, mappedPort int) string {
	t.Helper()
	conn, err := net.ListenPacket("udp4", net.JoinHostPort(bindIP, "0"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, rerr := conn.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if n < 20 || buf[0] != 0x00 || buf[1] != 0x01 {
				continue
			}
			cookie := uint32(0x2112A442)
			body := make([]byte, 8)
			body[1] = 0x01
			binary.BigEndian.PutUint16(body[2:], uint16(mappedPort)^uint16(cookie>>16))
			ip := net.IPv4(198, 51, 100, 7).To4()
			for i := 0; i < 4; i++ {
				body[4+i] = ip[i] ^ byte(cookie>>(24-8*i))
			}
			pkt := make([]byte, 20+4+len(body))
			pkt[0], pkt[1] = 0x01, 0x01
			binary.BigEndian.PutUint16(pkt[2:], uint16(4+len(body)))
			binary.BigEndian.PutUint32(pkt[4:], cookie)
			copy(pkt[8:20], buf[8:20])
			binary.BigEndian.PutUint16(pkt[20:], 0x0020)
			binary.BigEndian.PutUint16(pkt[22:], uint16(len(body)))
			copy(pkt[24:], body)
			_, _ = conn.WriteTo(pkt, addr)
		}
	}()
	return conn.LocalAddr().String()
}

func TestRunCenterGatewayProbes_EarlyReturns(t *testing.T) {
	conn, queries, settings, cmdSvc := gatewayProbeWorld(t)
	logger := discardLogger()
	cfg := &config.Config{}
	ctx := context.Background()

	runCenterGatewayProbes(nil, settings, queries, cmdSvc, logger) // nil cfg
	runCenterGatewayProbes(cfg, settings, nil, cmdSvc, logger)     // nil queries
	runCenterGatewayProbes(cfg, settings, queries, nil, logger)    // nil cmd service
	runCenterGatewayProbes(cfg, settings, queries, cmdSvc, logger) // no overlay

	off := false
	require.NoError(t, settings.Set(ctx, service.SettingProbeNat, config.ProbeNATConfig{Enabled: &off}))
	runCenterGatewayProbes(cfg, nil, queries, cmdSvc, logger) // disabled, nil settings

	on := true
	require.NoError(t, settings.Set(ctx, service.SettingProbeNat, config.ProbeNATConfig{
		Enabled: &on,
		Servers: []config.ProbeSTUNServer{{Endpoint: "127.0.0.1:3478", Enabled: true}},
	}))
	runCenterGatewayProbes(cfg, settings, queries, cmdSvc, logger) // fewer than two servers
	_ = conn
}

func TestRunCenterGatewayProbes_Networks(t *testing.T) {
	conn, queries, settings, cmdSvc := gatewayProbeWorld(t)
	logger := discardLogger()
	cfg := &config.Config{}
	ctx := context.Background()
	local := firstLocalIPv4(t)
	// The center binds the source socket to a real local address, so the fake
	// STUN servers listen on that same address (self-routing stays local).
	srvA := fakeRouteSTUNServer(t, local, 40000)
	srvB := fakeRouteSTUNServer(t, local, 40001)
	on := true
	require.NoError(t, settings.Set(ctx, service.SettingProbeNat, config.ProbeNATConfig{
		Enabled: &on,
		Servers: []config.ProbeSTUNServer{{Endpoint: srvA, Enabled: true}, {Endpoint: srvB, Enabled: true}},
	}))

	// Agent-owned: the agent probes its gateway, the center must skip it.
	_, err := conn.ExecContext(ctx, `INSERT INTO networks (name, cidr, agent_id) VALUES ('agent-net', '192.168.50.0/24', 'agent-a')`)
	require.NoError(t, err)
	// No CIDR: nothing to bind to.
	_, err = conn.ExecContext(ctx, `INSERT INTO networks (name) VALUES ('no-cidr')`)
	require.NoError(t, err)
	// CIDR the center is not on: skipped.
	_, err = conn.ExecContext(ctx, `INSERT INTO networks (name, cidr) VALUES ('elsewhere', '192.0.2.0/24')`)
	require.NoError(t, err)

	// Local network with a gateway device: probe succeeds and attaches.
	res, err := conn.ExecContext(ctx, `INSERT INTO networks (name, cidr) VALUES ('local-net', ?)`, local+"/32")
	require.NoError(t, err)
	netID, err := res.LastInsertId()
	require.NoError(t, err)
	_, err = conn.ExecContext(ctx, `INSERT INTO devices (device_uuid, name, ip_address, type, network_id, status) VALUES ('uuid-gw', 'gw', ?, 'router', ?, 'online')`, local, netID)
	require.NoError(t, err)

	runCenterGatewayProbes(cfg, settings, queries, cmdSvc, logger)

	var attrs string
	require.NoError(t, conn.QueryRow(`SELECT scan_attributes FROM devices WHERE network_id = ? AND type = 'router'`, netID).Scan(&attrs))
	require.Contains(t, attrs, "nat_mapping")
}

func TestRunStartupAgentGatewayProbes(t *testing.T) {
	conn, queries, settings, cmdSvc := gatewayProbeWorld(t)
	logger := discardLogger()
	ctx := context.Background()

	runStartupAgentGatewayProbes(settings, nil, cmdSvc, logger)  // nil queries
	runStartupAgentGatewayProbes(nil, queries, cmdSvc, logger)   // nil settings
	runStartupAgentGatewayProbes(settings, queries, nil, logger) // nil cmd service

	on := true
	require.NoError(t, settings.Set(ctx, service.SettingProbeNat, config.ProbeNATConfig{
		Enabled: &on,
		Servers: []config.ProbeSTUNServer{{Endpoint: "127.0.0.1:3478", Enabled: true}},
	}))
	runStartupAgentGatewayProbes(settings, queries, cmdSvc, logger) // no agents yet

	_, err := conn.ExecContext(ctx, `INSERT INTO networks (name, cidr, agent_id) VALUES ('agent-net', '192.168.50.0/24', 'agent-a')`)
	require.NoError(t, err)
	runStartupAgentGatewayProbes(settings, queries, cmdSvc, logger) // dispatch path
}
