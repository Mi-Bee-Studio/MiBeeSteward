// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Copyright (c) 2026 Mi-Bee Studio. All rights reserved.
//
// This file is part of MiBee Steward, distributed under the GNU Affero General
// Public License v3.0 or later; see LICENSE for the full text. A commercial
// license is available for use cases the AGPL does not accommodate; see
// LICENSE-COMMERCIAL.md.

package wake

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"mibee-steward/internal/config"
	"mibee-steward/internal/db"
	"mibee-steward/internal/domain"
	"mibee-steward/internal/netinfo"
	"mibee-steward/internal/testutil"
)

type fakeLocalSender struct {
	target  LocalTarget
	resolve error
	sendErr error
	sends   [][]byte
}

func (f *fakeLocalSender) Resolve(net.IP) (LocalTarget, error) {
	if f.resolve != nil {
		return LocalTarget{}, f.resolve
	}
	return f.target, nil
}

func (f *fakeLocalSender) Send(_ context.Context, _ LocalTarget, mac net.HardwareAddr, _ int, repeat int) error {
	if f.sendErr != nil {
		return f.sendErr
	}
	pkt, _ := MagicPacket(mac)
	for i := 0; i < repeat; i++ {
		f.sends = append(f.sends, pkt)
	}
	return nil
}

type fakeAudit struct {
	entries []AuditEntry
}

func (f *fakeAudit) Log(_ context.Context, e AuditEntry) {
	f.entries = append(f.entries, e)
}

type fakeEnqueuer struct {
	agentID string
	command string
	payload map[string]interface{}
	err     error
}

func (f *fakeEnqueuer) Enqueue(_ context.Context, agentID, command string, payload map[string]interface{}) (db.AgentCommand, error) {
	f.agentID, f.command, f.payload = agentID, command, payload
	if f.err != nil {
		return db.AgentCommand{}, f.err
	}
	return db.AgentCommand{ID: 42, AgentID: agentID, Command: command, Status: "pending"}, nil
}

func testCfg() config.WakeConfig {
	return config.WakeConfig{
		Enabled:              true,
		DefaultPort:          9,
		Repeat:               2,
		CooldownSeconds:      30,
		VerifyTimeoutSeconds: 300,
		AgentStaleSeconds:    300,
	}
}

func newWakeTestService(t *testing.T, cfg config.WakeConfig, local LocalSender, enq AgentEnqueuer) (*Service, *sql.DB, *db.Queries) {
	t.Helper()
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc, err := NewService(context.Background(), conn, cfg, enq, nil, logger)
	require.NoError(t, err)
	if local != nil {
		svc.SetLocalSender(local)
	}
	return svc, conn, db.New(conn)
}

func seedNetwork(t *testing.T, conn *sql.DB, name, cidr, agentID string) int64 {
	t.Helper()
	var agent interface{}
	if agentID != "" {
		agent = agentID
	}
	res, err := conn.Exec(`INSERT INTO networks (name, cidr, agent_id) VALUES (?, ?, ?)`, name, cidr, agent)
	require.NoError(t, err)
	id, err := res.LastInsertId()
	require.NoError(t, err)
	return id
}

func seedDevice(t *testing.T, conn *sql.DB, name, ip, mac string, networkID *int64, status string) int64 {
	t.Helper()
	res, err := conn.Exec(`INSERT INTO devices (device_uuid, name, type, status, ip_address, mac_address, network_id)
		VALUES (?, ?, 'pc', ?, ?, ?, ?)`,
		"uuid-"+name, name, status, ip, mac, networkID)
	require.NoError(t, err)
	id, err := res.LastInsertId()
	require.NoError(t, err)
	return id
}

func TestMagicPacketShape(t *testing.T) {
	pkt, err := MagicPacket(net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	require.NoError(t, err)
	require.Len(t, pkt, 102)
	for i := 0; i < 6; i++ {
		require.Equal(t, byte(0xff), pkt[i])
	}
	for i := 0; i < 16; i++ {
		require.Equal(t, []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}, pkt[6+i*6:12+i*6])
	}
}

func TestParseMACValidation(t *testing.T) {
	got, err := ParseMAC("00:11:22:33:44:55")
	require.NoError(t, err)
	require.Equal(t, "00:11:22:33:44:55", got.String())
	_, err = ParseMAC("01:11:22:33:44:55")
	require.ErrorIs(t, err, ErrMACInvalid)
	_, err = ParseMAC("00:11:22:33:44")
	require.ErrorIs(t, err, ErrMACInvalid)
	_, err = ParseMAC("")
	require.ErrorIs(t, err, ErrMACRequired)
}

func TestResolveOnLinkPicksMostSpecific(t *testing.T) {
	ifaces := []netinfo.Interface{
		{Name: "eth0", IPv4: "192.168.1.10", CIDR: "192.168.1.0/24", Kind: netinfo.KindLan, Primary: true},
		{Name: "eth1", IPv4: "10.0.0.2", CIDR: "10.0.0.0/16", Kind: netinfo.KindLan},
	}
	target, err := resolveOnLink(net.ParseIP("10.0.0.42"), ifaces)
	require.NoError(t, err)
	require.Equal(t, "eth1", target.Interface)
	require.Equal(t, "10.0.255.255", target.Broadcast.String())

	_, err = resolveOnLink(net.ParseIP("172.16.0.5"), ifaces)
	require.ErrorIs(t, err, ErrNoSender)
}

func TestNextRun(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	next, err := NextRun("0 8 * * *", "UTC", now)
	require.NoError(t, err)
	require.Equal(t, time.Date(2026, 1, 2, 8, 0, 0, 0, time.UTC), next)

	_, err = NextRun("not a cron", "UTC", now)
	require.ErrorIs(t, err, ErrInvalidCron)
	_, err = NextRun("0 8 * * *", "Mars/Olympus", now)
	require.ErrorIs(t, err, ErrInvalidTimezone)
}

func TestRequestCenterLocalSendsAndRecords(t *testing.T) {
	ctx := context.Background()
	local := &fakeLocalSender{target: LocalTarget{Interface: "eth0", SourceIP: net.ParseIP("192.168.1.10"), Broadcast: net.ParseIP("192.168.1.255")}}
	svc, conn, q := newWakeTestService(t, testCfg(), local, nil)
	devID := seedDevice(t, conn, "desk", "192.168.1.50", "00:11:22:33:44:55", nil, "offline")

	attempt, err := svc.Request(ctx, devID, domain.WakeRequest{})
	require.NoError(t, err)
	require.Equal(t, domain.WakeAttemptSent, attempt.Status)
	require.Equal(t, domain.WakeSenderCenter, attempt.SenderKind)
	require.Len(t, local.sends, 2)
	require.Equal(t, "192.168.1.255", attempt.Broadcast)

	row, err := q.GetWakeAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	require.Equal(t, domain.WakeAttemptSent, row.Status)
	require.NotNil(t, row.SentAt)
	cfgRow, err := q.GetWakeConfig(ctx, devID)
	require.NoError(t, err)
	require.Equal(t, "sent", cfgRow.LastWakeResult)
}

func TestRequestAgentQueuesCommand(t *testing.T) {
	ctx := context.Background()
	enq := &fakeEnqueuer{}
	svc, conn, q := newWakeTestService(t, testCfg(), &fakeLocalSender{resolve: ErrNoSender}, enq)
	netID := seedNetwork(t, conn, "lan-62", "192.168.2.0/24", "agent-62")
	devID := seedDevice(t, conn, "pc-62", "192.168.2.50", "00:11:22:33:44:66", &netID, "offline")
	_, err := conn.Exec(`INSERT INTO agent_status (agent_id, supported_commands, last_report_at) VALUES (?, ?, ?)`,
		"agent-62", "scan,wake", time.Now().UTC())
	require.NoError(t, err)

	attempt, err := svc.Request(ctx, devID, domain.WakeRequest{})
	require.NoError(t, err)
	require.Equal(t, domain.WakeAttemptQueued, attempt.Status)
	require.Equal(t, domain.WakeSenderAgent, attempt.SenderKind)
	require.Equal(t, "agent-62", attempt.SenderID)
	require.Equal(t, "wake", enq.command)
	require.Equal(t, "agent-62", enq.agentID)
	require.Equal(t, 9, enq.payload["port"])
	require.Equal(t, "00:11:22:33:44:66", enq.payload["mac"])

	row, err := q.GetWakeAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	require.NotNil(t, row.AgentCommandID)

	_, err = conn.Exec(`INSERT INTO agent_commands (id, agent_id, command, payload, status) VALUES (42, 'agent-62', 'wake', '{}', 'acknowledged')`)
	require.NoError(t, err)
	svc.OnAgentCommandComplete(ctx, 42, "done", `{"sent":3,"broadcast":"192.168.2.255"}`)
	row, err = q.GetWakeAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	require.Equal(t, domain.WakeAttemptSent, row.Status)
	require.Equal(t, "192.168.2.255", row.Broadcast)
}

func TestRequestRejectsOnlineUnlessForcedAndCooldown(t *testing.T) {
	ctx := context.Background()
	local := &fakeLocalSender{target: LocalTarget{Interface: "eth0", SourceIP: net.ParseIP("192.168.1.10"), Broadcast: net.ParseIP("192.168.1.255")}}
	svc, conn, _ := newWakeTestService(t, testCfg(), local, nil)
	devID := seedDevice(t, conn, "online", "192.168.1.51", "00:11:22:33:44:77", nil, "online")

	_, err := svc.Request(ctx, devID, domain.WakeRequest{})
	require.ErrorIs(t, err, ErrDeviceOnline)

	_, err = svc.Request(ctx, devID, domain.WakeRequest{Force: true})
	require.NoError(t, err)
	_, err = svc.Request(ctx, devID, domain.WakeRequest{Force: true})
	require.ErrorIs(t, err, ErrCooldown)
}

func TestVerifyMarksOnlineAndCapability(t *testing.T) {
	ctx := context.Background()
	svc, conn, q := newWakeTestService(t, testCfg(), &fakeLocalSender{}, nil)
	devID := seedDevice(t, conn, "sleepy", "192.168.1.52", "00:11:22:33:44:88", nil, "offline")

	sentAt := time.Now().UTC().Add(-10 * time.Second)
	attempt, err := q.CreateWakeAttempt(ctx, db.CreateWakeAttemptParams{
		DeviceID: devID, Source: "manual", SenderKind: "center", Mac: "00:11:22:33:44:88",
		Ip: "192.168.1.52", Port: 9, Status: domain.WakeAttemptQueued,
	})
	require.NoError(t, err)
	require.NoError(t, q.MarkWakeAttemptSent(ctx, db.MarkWakeAttemptSentParams{
		Broadcast: "192.168.1.255", SentAt: &sentAt, ID: attempt.ID,
	}))
	onlineSince := time.Now().UTC().Add(-5 * time.Second)
	_, err = conn.Exec(`UPDATE devices SET status='online', online_since=? WHERE id=?`, onlineSince, devID)
	require.NoError(t, err)

	svc.VerifyOnce(ctx)
	row, err := q.GetWakeAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	require.Equal(t, domain.WakeAttemptOnline, row.Status)
	require.NotNil(t, row.OnlineAt)
	cfgRow, err := q.GetWakeConfig(ctx, devID)
	require.NoError(t, err)
	require.Equal(t, domain.WakeCapabilityVerified, cfgRow.WakeCapability)
	require.NotNil(t, cfgRow.VerifiedAt)
}

func TestVerifyExpiresQueuedAttempt(t *testing.T) {
	ctx := context.Background()
	svc, conn, q := newWakeTestService(t, testCfg(), &fakeLocalSender{}, nil)
	devID := seedDevice(t, conn, "expire", "192.168.1.53", "00:11:22:33:44:99", nil, "offline")
	attempt, err := q.CreateWakeAttempt(ctx, db.CreateWakeAttemptParams{
		DeviceID: devID, Source: "manual", SenderKind: "agent", SenderID: "agent-x",
		Mac: "00:11:22:33:44:99", Ip: "192.168.1.53", Port: 9, Status: domain.WakeAttemptQueued,
	})
	require.NoError(t, err)
	old := time.Now().UTC().Add(-5 * time.Minute)
	_, err = conn.Exec(`UPDATE wake_attempts SET created_at=? WHERE id=?`, old, attempt.ID)
	require.NoError(t, err)
	svc.VerifyOnce(ctx)
	row, err := q.GetWakeAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	require.Equal(t, domain.WakeAttemptExpired, row.Status)
}

func TestVerifyMarksTimeoutAndFailedCapability(t *testing.T) {
	ctx := context.Background()
	svc, conn, q := newWakeTestService(t, testCfg(), &fakeLocalSender{}, nil)
	devID := seedDevice(t, conn, "timeout", "192.168.1.72", "00:11:22:33:48:03", nil, "offline")
	attempt, err := q.CreateWakeAttempt(ctx, db.CreateWakeAttemptParams{
		DeviceID: devID, Source: "manual", SenderKind: "center", Mac: "00:11:22:33:48:03",
		Ip: "192.168.1.72", Port: 9, Status: domain.WakeAttemptQueued,
	})
	require.NoError(t, err)
	old := time.Now().UTC().Add(-10 * time.Minute)
	require.NoError(t, q.MarkWakeAttemptSent(ctx, db.MarkWakeAttemptSentParams{
		Broadcast: "192.168.1.255", SentAt: &old, ID: attempt.ID,
	}))

	svc.VerifyOnce(ctx)
	row, err := q.GetWakeAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	require.Equal(t, domain.WakeAttemptTimeout, row.Status)
	cfgRow, err := q.GetWakeConfig(ctx, devID)
	require.NoError(t, err)
	require.Equal(t, domain.WakeCapabilityFailed, cfgRow.WakeCapability)
	require.Nil(t, cfgRow.VerifiedAt)
}

func TestRequestWritesAuditEntry(t *testing.T) {
	ctx := context.Background()
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	audit := &fakeAudit{}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc, err := NewService(ctx, conn, testCfg(), nil, audit, logger)
	require.NoError(t, err)
	svc.SetLocalSender(&fakeLocalSender{target: LocalTarget{
		Interface: "eth0", SourceIP: net.ParseIP("192.168.1.10"), Broadcast: net.ParseIP("192.168.1.255"),
	}})
	devID := seedDevice(t, conn, "audited", "192.168.1.73", "00:11:22:33:48:04", nil, "offline")
	_, err = svc.Request(ctx, devID, domain.WakeRequest{})
	require.NoError(t, err)
	require.Len(t, audit.entries, 1)
	require.Equal(t, "device.wake", audit.entries[0].Action)
	require.Equal(t, "device", audit.entries[0].ResourceType)
}

func TestTriggerScheduleSuccessFailureAndScope(t *testing.T) {
	ctx := context.Background()
	local := &fakeLocalSender{target: LocalTarget{
		Interface: "eth0", SourceIP: net.ParseIP("192.168.1.10"), Broadcast: net.ParseIP("192.168.1.255"),
	}}
	svc, conn, q := newWakeTestService(t, testCfg(), local, nil)
	devID := seedDevice(t, conn, "trigger", "192.168.1.74", "00:11:22:33:48:05", nil, "offline")
	sched, err := svc.CreateSchedule(ctx, domain.WakeScheduleInput{
		DeviceID: devID, Name: "now", CronExpr: "0 8 * * *", Timezone: "UTC",
	}, Actor{})
	require.NoError(t, err)

	attempt, err := svc.TriggerSchedule(ctx, sched.ID, Actor{})
	require.NoError(t, err)
	require.Equal(t, domain.WakeAttemptSent, attempt.Status)
	row, err := q.GetWakeSchedule(ctx, sched.ID)
	require.NoError(t, err)
	require.NotNil(t, row.LastAttemptID)
	require.Equal(t, domain.WakeAttemptSent, row.LastStatus)

	// Object scope still applies to "run now".
	scoped := context.WithValue(ctx, domain.ContextKeyUserScope, domain.Scope{NetworkIDs: []int64{999}})
	_, err = svc.TriggerSchedule(scoped, sched.ID, Actor{})
	require.ErrorIs(t, err, ErrDeviceOutOfScope)

	// A failed send still persists the attempt and surfaces it on the card.
	failDev := seedDevice(t, conn, "trigger-fail", "192.168.1.75", "00:11:22:33:48:06", nil, "offline")
	failSched, err := svc.CreateSchedule(ctx, domain.WakeScheduleInput{
		DeviceID: failDev, Name: "fail", CronExpr: "0 8 * * *", Timezone: "UTC",
	}, Actor{})
	require.NoError(t, err)
	local.sendErr = errors.New("socket")
	_, err = svc.TriggerSchedule(ctx, failSched.ID, Actor{})
	require.ErrorIs(t, err, ErrSendFailed)
	failRow, err := q.GetWakeSchedule(ctx, failSched.ID)
	require.NoError(t, err)
	require.NotNil(t, failRow.LastAttemptID)
	require.Equal(t, domain.WakeAttemptFailed, failRow.LastStatus)
}

func TestScheduleOnceTriggersWake(t *testing.T) {
	ctx := context.Background()
	local := &fakeLocalSender{target: LocalTarget{Interface: "eth0", SourceIP: net.ParseIP("192.168.1.10"), Broadcast: net.ParseIP("192.168.1.255")}}
	svc, conn, q := newWakeTestService(t, testCfg(), local, nil)
	devID := seedDevice(t, conn, "scheduled", "192.168.1.54", "00:11:22:33:44:aa", nil, "offline")
	sched, err := svc.CreateSchedule(ctx, domain.WakeScheduleInput{
		DeviceID: devID, Name: "morning", CronExpr: "* * * * *", Timezone: "UTC",
	}, Actor{})
	require.NoError(t, err)
	past := time.Now().UTC().Add(-time.Minute)
	_, err = conn.Exec(`UPDATE wake_schedules SET next_run_at=? WHERE id=?`, past, sched.ID)
	require.NoError(t, err)

	svc.ScheduleOnce(ctx)
	require.NotEmpty(t, local.sends)
	row, err := q.GetWakeSchedule(ctx, sched.ID)
	require.NoError(t, err)
	require.NotNil(t, row.LastAttemptID)
	require.NotEqual(t, "running", row.LastStatus)
	require.NotNil(t, row.NextRunAt)
}

func TestUpdateConfigValidates(t *testing.T) {
	ctx := context.Background()
	svc, conn, _ := newWakeTestService(t, testCfg(), &fakeLocalSender{}, nil)
	devID := seedDevice(t, conn, "cfg", "192.168.1.55", "00:11:22:33:44:bb", nil, "offline")
	enabled := true
	badMAC := "nope"
	_, err := svc.UpdateConfig(ctx, devID, domain.WakeConfigInput{Enabled: &enabled, MACOverride: &badMAC}, Actor{})
	require.ErrorIs(t, err, ErrMACInvalid)
	badPort := 0
	_, err = svc.UpdateConfig(ctx, devID, domain.WakeConfigInput{Port: &badPort}, Actor{})
	require.ErrorIs(t, err, ErrPortInvalid)
	good := "00:11:22:33:44:cc"
	out, err := svc.UpdateConfig(ctx, devID, domain.WakeConfigInput{Enabled: &enabled, MACOverride: &good}, Actor{})
	require.NoError(t, err)
	require.Equal(t, good, out.MACOverride)
}

func TestOnAgentCommandCompleteIgnoresTerminal(t *testing.T) {
	ctx := context.Background()
	svc, conn, q := newWakeTestService(t, testCfg(), &fakeLocalSender{}, nil)
	devID := seedDevice(t, conn, "terminal", "192.168.1.56", "00:11:22:33:44:dd", nil, "offline")
	cmdID := int64(77)
	_, err := conn.Exec(`INSERT INTO agent_commands (id, agent_id, command, payload, status) VALUES (?, 'agent-x', 'wake', '{}', 'acknowledged')`, cmdID)
	require.NoError(t, err)
	attempt, err := q.CreateWakeAttempt(ctx, db.CreateWakeAttemptParams{
		DeviceID: devID, Source: "manual", SenderKind: "agent", Mac: "00:11:22:33:44:dd",
		Ip: "192.168.1.56", Port: 9, Status: domain.WakeAttemptQueued, AgentCommandID: &cmdID,
	})
	require.NoError(t, err)
	now := time.Now().UTC()
	require.NoError(t, q.MarkWakeAttemptOnline(ctx, db.MarkWakeAttemptOnlineParams{
		OnlineAt: &now, CompletedAt: &now, ID: attempt.ID,
	}))
	svc.OnAgentCommandComplete(ctx, cmdID, "failed", `{"error":"late"}`)
	row, err := q.GetWakeAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	require.Equal(t, domain.WakeAttemptOnline, row.Status)
}

func TestRequestErrorBranches(t *testing.T) {
	ctx := context.Background()
	cfg := testCfg()
	svc, conn, q := newWakeTestService(t, cfg, &fakeLocalSender{target: LocalTarget{
		Interface: "eth0", SourceIP: net.ParseIP("192.168.1.10"), Broadcast: net.ParseIP("192.168.1.255"),
	}}, &fakeEnqueuer{})

	devID := seedDevice(t, conn, "errors", "192.168.1.70", "00:11:22:33:45:01", nil, "offline")
	onlineID := seedDevice(t, conn, "online-err", "192.168.1.71", "00:11:22:33:45:02", nil, "online")
	disabledID := seedDevice(t, conn, "disabled", "192.168.1.72", "00:11:22:33:45:03", nil, "offline")
	noMACID := seedDevice(t, conn, "no-mac", "192.168.1.73", "", nil, "offline")
	noIPID := seedDevice(t, conn, "no-ip", "", "00:11:22:33:45:04", nil, "offline")

	_, err := svc.Request(ctx, onlineID, domain.WakeRequest{})
	require.ErrorIs(t, err, ErrDeviceOnline)
	_, err = svc.Request(ctx, noMACID, domain.WakeRequest{})
	require.ErrorIs(t, err, ErrNoMAC)
	_, err = svc.Request(ctx, noIPID, domain.WakeRequest{})
	require.ErrorIs(t, err, ErrNoIP)

	enabled := int64(0)
	_, err = q.UpsertWakeConfig(ctx, db.UpsertWakeConfigParams{
		DeviceID: disabledID, Enabled: enabled, Port: 9,
	})
	require.NoError(t, err)
	_, err = svc.Request(ctx, disabledID, domain.WakeRequest{})
	require.ErrorIs(t, err, ErrDeviceWakeOff)

	_, err = svc.Request(ctx, devID, domain.WakeRequest{Sender: domain.WakeSenderRemote})
	require.ErrorIs(t, err, ErrRemoteNotEnabled)

	// Agent offline / unsupported / no sender.
	netID := seedNetwork(t, conn, "agent-net", "192.168.9.0/24", "agent-9")
	agentDev := seedDevice(t, conn, "agent-dev", "192.168.9.50", "00:11:22:33:45:05", &netID, "offline")
	_, err = svc.Request(ctx, agentDev, domain.WakeRequest{Sender: domain.WakeSenderAgent})
	require.ErrorIs(t, err, ErrAgentOffline)

	_, err = conn.Exec(`INSERT INTO agent_status (agent_id, supported_commands, last_report_at) VALUES (?, ?, ?)`,
		"agent-9", "scan", time.Now().UTC())
	require.NoError(t, err)
	_, err = svc.Request(ctx, agentDev, domain.WakeRequest{Sender: domain.WakeSenderAgent})
	require.ErrorIs(t, err, ErrAgentUnsupported)

	// An invalid override is rejected before any packet is sent.
	badOverride := "10.0.0.1"
	_, err = q.UpsertWakeConfig(ctx, db.UpsertWakeConfigParams{
		DeviceID: devID, Enabled: 1, BroadcastOverride: badOverride, Port: 9,
	})
	require.NoError(t, err)
	_, err = svc.Request(ctx, devID, domain.WakeRequest{})
	require.ErrorIs(t, err, ErrBroadcastInvalid)

	// Global switch off.
	cfg.Enabled = false
	off, _, _ := newWakeTestService(t, cfg, &fakeLocalSender{}, nil)
	_, err = off.Request(ctx, 1, domain.WakeRequest{})
	require.ErrorIs(t, err, ErrWakeDisabled)
}

func TestStatusReasons(t *testing.T) {
	ctx := context.Background()
	svc, conn, q := newWakeTestService(t, testCfg(), &fakeLocalSender{
		target: LocalTarget{Interface: "eth0", SourceIP: net.ParseIP("192.168.1.10"), Broadcast: net.ParseIP("192.168.1.255")},
	}, nil)
	noMAC := seedDevice(t, conn, "st-nomac", "192.168.1.80", "", nil, "offline")
	noIP := seedDevice(t, conn, "st-noip", "", "00:11:22:33:45:10", nil, "offline")
	online := seedDevice(t, conn, "st-online", "192.168.1.82", "00:11:22:33:45:11", nil, "online")
	disabled := seedDevice(t, conn, "st-disabled", "192.168.1.83", "00:11:22:33:45:12", nil, "offline")
	_, err := q.UpsertWakeConfig(ctx, db.UpsertWakeConfigParams{DeviceID: disabled, Enabled: 0, Port: 9})
	require.NoError(t, err)

	for _, tc := range []struct {
		id     int64
		reason string
	}{
		{noMAC, "no_mac"}, {noIP, "no_ip"}, {online, "device_online"}, {disabled, "device_wake_disabled"},
	} {
		st, err := svc.Status(ctx, tc.id)
		require.NoError(t, err)
		require.False(t, st.Available)
		require.Equal(t, tc.reason, st.Reason)
	}
}

func TestStatusAndAttemptHistory(t *testing.T) {
	ctx := context.Background()
	local := &fakeLocalSender{target: LocalTarget{Interface: "eth0", SourceIP: net.ParseIP("192.168.1.10"), Broadcast: net.ParseIP("192.168.1.255")}}
	svc, conn, _ := newWakeTestService(t, testCfg(), local, nil)
	devID := seedDevice(t, conn, "status", "192.168.1.60", "00:11:22:33:44:ee", nil, "offline")

	status, err := svc.Status(ctx, devID)
	require.NoError(t, err)
	require.True(t, status.Enabled)
	require.True(t, status.Available)
	require.Equal(t, domain.WakeSenderCenter, status.SenderKind)

	_, err = svc.Request(ctx, devID, domain.WakeRequest{})
	require.NoError(t, err)
	attempts, total, err := svc.ListAttempts(ctx, devID, 10, 0)
	require.NoError(t, err)
	require.Equal(t, 1, total)
	require.Len(t, attempts, 1)
	require.Equal(t, devID, attempts[0].DeviceID)
}

func TestScheduleCRUD(t *testing.T) {
	ctx := context.Background()
	local := &fakeLocalSender{target: LocalTarget{Interface: "eth0", SourceIP: net.ParseIP("192.168.1.10"), Broadcast: net.ParseIP("192.168.1.255")}}
	svc, conn, _ := newWakeTestService(t, testCfg(), local, nil)
	devID := seedDevice(t, conn, "crud", "192.168.1.61", "00:11:22:33:44:ef", nil, "offline")

	created, err := svc.CreateSchedule(ctx, domain.WakeScheduleInput{
		DeviceID: devID, Name: "morning", CronExpr: "0 8 * * *", Timezone: "UTC",
	}, Actor{})
	require.NoError(t, err)
	require.NotNil(t, created.NextRunAt)

	list, err := svc.ListSchedules(ctx, domain.Scope{Global: true})
	require.NoError(t, err)
	require.Len(t, list, 1)

	enabled := false
	updated, err := svc.UpdateSchedule(ctx, created.ID, domain.WakeScheduleInput{
		Name: "disabled", CronExpr: "0 9 * * *", Timezone: "UTC", Enabled: &enabled,
	}, Actor{})
	require.NoError(t, err)
	require.False(t, updated.Enabled)
	require.Nil(t, updated.NextRunAt)

	enabled = true
	_, err = svc.UpdateSchedule(ctx, created.ID, domain.WakeScheduleInput{
		Name: "enabled", CronExpr: "0 9 * * *", Timezone: "UTC", Enabled: &enabled,
	}, Actor{})
	require.NoError(t, err)
	attempt, err := svc.TriggerSchedule(ctx, created.ID, Actor{})
	require.NoError(t, err)
	require.Equal(t, devID, attempt.DeviceID)

	require.NoError(t, svc.DeleteSchedule(ctx, created.ID, Actor{}))
	err = svc.DeleteSchedule(ctx, created.ID, Actor{})
	require.ErrorIs(t, err, ErrScheduleNotFound)
}

func TestStartStop(t *testing.T) {
	svc, _, _ := newWakeTestService(t, testCfg(), &fakeLocalSender{}, nil)
	svc.Start(context.Background())
	require.Equal(t, 9, svc.Config().DefaultPort)
	svc.Stop()
	svc.Stop() // idempotent
}

func TestLocalSenderSendRoundTrip(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)
	defer listener.Close()
	port := listener.LocalAddr().(*net.UDPAddr).Port

	got := make(chan int, 1)
	go func() {
		buf := make([]byte, 200)
		_ = listener.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, _ := listener.ReadFromUDP(buf)
		got <- n
	}()

	target := LocalTarget{Interface: "loopback", SourceIP: net.ParseIP("127.0.0.1"), Broadcast: net.ParseIP("127.0.0.1")}
	mac, _ := net.ParseMAC("00:11:22:33:44:55")
	require.NoError(t, (SystemLocalSender{}).Send(context.Background(), target, mac, port, 1))
	require.Equal(t, 102, <-got)
}

func TestLocalSenderSendValidation(t *testing.T) {
	ctx := context.Background()
	mac, _ := net.ParseMAC("00:11:22:33:44:55")
	require.ErrorIs(t, (SystemLocalSender{}).Send(ctx, LocalTarget{}, mac, 9, 1), ErrSendFailed)
	require.ErrorIs(t, (SystemLocalSender{}).Send(ctx,
		LocalTarget{SourceIP: net.ParseIP("127.0.0.1"), Broadcast: net.ParseIP("127.0.0.1")},
		nil, 9, 1), ErrMACInvalid)
	require.NoError(t, (SystemLocalSender{}).Send(ctx,
		LocalTarget{SourceIP: net.ParseIP("127.0.0.1"), Broadcast: net.ParseIP("127.0.0.1")},
		mac, 9, 0))
}

func TestResolveOnLinkSkipsInvalidInterfaces(t *testing.T) {
	_, err := resolveOnLink(net.ParseIP("2001:db8::1"), nil)
	require.ErrorIs(t, err, ErrIPInvalid)
	ifaces := []netinfo.Interface{
		{Name: "vpn0", IPv4: "10.1.0.2", CIDR: "10.1.0.0/24", Kind: netinfo.KindVPN},
		{Name: "bad-cidr", IPv4: "10.2.0.2", CIDR: "garbage", Kind: netinfo.KindLan},
		{Name: "slash31", IPv4: "10.3.0.2", CIDR: "10.3.0.0/31", Kind: netinfo.KindLan},
	}
	_, err = resolveOnLink(net.ParseIP("10.1.0.5"), ifaces)
	require.ErrorIs(t, err, ErrNoSender)
	_, err = resolveOnLink(net.ParseIP("10.3.0.1"), ifaces)
	require.ErrorIs(t, err, ErrNoSender)
}

func TestListAttemptsClampsPaging(t *testing.T) {
	ctx := context.Background()
	svc, conn, _ := newWakeTestService(t, testCfg(), &fakeLocalSender{}, nil)
	devID := seedDevice(t, conn, "paging", "192.168.1.76", "00:11:22:33:48:07", nil, "offline")
	rows, total, err := svc.ListAttempts(ctx, devID, 0, -5)
	require.NoError(t, err)
	require.Empty(t, rows)
	require.Zero(t, total)
	rows, _, err = svc.ListAttempts(ctx, devID, 1000, 0)
	require.NoError(t, err)
	require.Empty(t, rows)
}

func TestStatusReasonBranches(t *testing.T) {
	ctx := context.Background()
	local := &fakeLocalSender{target: LocalTarget{
		Interface: "eth0", SourceIP: net.ParseIP("192.168.1.10"), Broadcast: net.ParseIP("192.168.1.255"),
	}}
	svc, conn, _ := newWakeTestService(t, testCfg(), local, nil)
	disabled := false
	cfgOff := seedDevice(t, conn, "cfg-off", "192.168.1.77", "00:11:22:33:48:08", nil, "offline")
	_, err := svc.UpdateConfig(ctx, cfgOff, domain.WakeConfigInput{Enabled: &disabled}, Actor{})
	require.NoError(t, err)
	st, err := svc.Status(ctx, cfgOff)
	require.NoError(t, err)
	require.Equal(t, "device_wake_disabled", st.Reason)

	noMAC := seedDevice(t, conn, "no-mac", "", "", nil, "offline")
	st, err = svc.Status(ctx, noMAC)
	require.NoError(t, err)
	require.Equal(t, "no_mac", st.Reason)

	noIP := seedDevice(t, conn, "no-ip", "", "00:11:22:33:48:09", nil, "offline")
	st, err = svc.Status(ctx, noIP)
	require.NoError(t, err)
	require.Equal(t, "no_ip", st.Reason)

	online := seedDevice(t, conn, "online", "192.168.1.78", "00:11:22:33:48:0a", nil, "online")
	st, err = svc.Status(ctx, online)
	require.NoError(t, err)
	require.Equal(t, "device_online", st.Reason)

	offCfg := testCfg()
	offCfg.Enabled = false
	offSvc, conn2, _ := newWakeTestService(t, offCfg, local, nil)
	offDev := seedDevice(t, conn2, "wake-off", "192.168.1.79", "00:11:22:33:48:0b", nil, "offline")
	st, err = offSvc.Status(ctx, offDev)
	require.NoError(t, err)
	require.Equal(t, "wake_disabled", st.Reason)
}

func TestUpdateConfigValidOverrides(t *testing.T) {
	ctx := context.Background()
	svc, conn, _ := newWakeTestService(t, testCfg(), &fakeLocalSender{}, nil)
	devID := seedDevice(t, conn, "cfg-valid", "192.168.1.80", "00:11:22:33:48:0c", nil, "offline")
	mac := "AA:BB:CC:DD:EE:FF"
	bcast := "192.168.1.255"
	port := 7
	cfg, err := svc.UpdateConfig(ctx, devID, domain.WakeConfigInput{
		MACOverride: &mac, BroadcastOverride: &bcast, Port: &port,
	}, Actor{})
	require.NoError(t, err)
	require.Equal(t, "aa:bb:cc:dd:ee:ff", cfg.MACOverride)
	require.Equal(t, bcast, cfg.BroadcastOverride)
	require.Equal(t, port, cfg.Port)

	multicast := "224.0.0.1"
	_, err = svc.UpdateConfig(ctx, devID, domain.WakeConfigInput{BroadcastOverride: &multicast}, Actor{})
	require.ErrorIs(t, err, ErrBroadcastInvalid)
}

func TestAgentForDeviceWithoutAgent(t *testing.T) {
	ctx := context.Background()
	svc, conn, _ := newWakeTestService(t, testCfg(), &fakeLocalSender{resolve: ErrNoSender}, &fakeEnqueuer{})
	netID := seedNetwork(t, conn, "no-agent-net", "192.168.90.0/24", "")
	devID := seedDevice(t, conn, "no-agent-dev", "192.168.90.5", "00:11:22:33:48:0d", &netID, "offline")
	_, err := svc.Request(ctx, devID, domain.WakeRequest{})
	require.ErrorIs(t, err, ErrNoSender)
}

func TestEnsureSchemaClosedDatabase(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	require.Error(t, EnsureSchema(context.Background(), conn))
}

func TestValidateBroadcastOverride(t *testing.T) {
	local := &fakeLocalSender{target: LocalTarget{Interface: "eth0", SourceIP: net.ParseIP("192.168.1.10"), Broadcast: net.ParseIP("192.168.1.255")}}
	svc, _, _ := newWakeTestService(t, testCfg(), local, nil)
	require.NoError(t, svc.validateBroadcastOverride(""))
	require.NoError(t, svc.validateBroadcastOverride("192.168.1.255"))
	require.ErrorIs(t, svc.validateBroadcastOverride("192.168.1.1"), ErrBroadcastInvalid)
	require.ErrorIs(t, svc.validateBroadcastOverride("not-an-ip"), ErrBroadcastInvalid)
}

func TestSystemLocalSenderResolveLocal(t *testing.T) {
	rep := netinfo.Snapshot()
	for _, iface := range rep.Interfaces {
		if iface.Kind == netinfo.KindVPN || iface.Kind == netinfo.KindVirtual {
			continue
		}
		ip := net.ParseIP(iface.IPv4).To4()
		if ip == nil {
			continue
		}
		target, err := (SystemLocalSender{}).Resolve(ip)
		if err != nil {
			continue
		}
		require.NotEmpty(t, target.Interface)
		require.NotNil(t, target.Broadcast)
		return
	}
	t.Skip("no eligible on-link LAN interface on this host")
}

func TestObservedAfter(t *testing.T) {
	sent := time.Now().UTC()
	before := sent.Add(-time.Minute)
	after := sent.Add(time.Minute)
	require.False(t, observedAfter(db.Device{}, nil))
	require.False(t, observedAfter(db.Device{OnlineSince: &before}, &sent))
	require.True(t, observedAfter(db.Device{OnlineSince: &after}, &sent))
	require.True(t, observedAfter(db.Device{LastSeen: &after}, &sent))
	require.False(t, observedAfter(db.Device{}, &sent))
}

func TestResultError(t *testing.T) {
	require.Equal(t, "agent failed", resultError(`{"error":"agent failed"}`))
	require.Equal(t, "plain failure", resultError("plain failure"))
}

func TestScheduleOnceSkipsOnlineDevice(t *testing.T) {
	ctx := context.Background()
	local := &fakeLocalSender{target: LocalTarget{Interface: "eth0", SourceIP: net.ParseIP("192.168.1.10"), Broadcast: net.ParseIP("192.168.1.255")}}
	svc, conn, q := newWakeTestService(t, testCfg(), local, nil)
	devID := seedDevice(t, conn, "online-sched", "192.168.1.62", "00:11:22:33:46:10", nil, "online")
	sched, err := svc.CreateSchedule(ctx, domain.WakeScheduleInput{
		DeviceID: devID, Name: "skip", CronExpr: "* * * * *", Timezone: "UTC",
	}, Actor{})
	require.NoError(t, err)
	past := time.Now().UTC().Add(-time.Minute)
	_, err = conn.Exec(`UPDATE wake_schedules SET next_run_at=? WHERE id=?`, past, sched.ID)
	require.NoError(t, err)
	svc.ScheduleOnce(ctx)
	row, err := q.GetWakeSchedule(ctx, sched.ID)
	require.NoError(t, err)
	require.Equal(t, "skipped_online", row.LastStatus)
	require.Empty(t, local.sends)
}

func TestOnAgentCommandCompleteFailed(t *testing.T) {
	ctx := context.Background()
	svc, conn, q := newWakeTestService(t, testCfg(), &fakeLocalSender{}, nil)
	devID := seedDevice(t, conn, "agent-fail", "192.168.1.63", "00:11:22:33:46:11", nil, "offline")
	cmdID := int64(88)
	_, err := conn.Exec(`INSERT INTO agent_commands (id, agent_id, command, payload, status) VALUES (?, 'agent-x', 'wake', '{}', 'acknowledged')`, cmdID)
	require.NoError(t, err)
	attempt, err := q.CreateWakeAttempt(ctx, db.CreateWakeAttemptParams{
		DeviceID: devID, Source: "manual", SenderKind: "agent", Mac: "00:11:22:33:46:11",
		Ip: "192.168.1.63", Port: 9, Status: domain.WakeAttemptQueued, AgentCommandID: &cmdID,
	})
	require.NoError(t, err)
	svc.OnAgentCommandComplete(ctx, cmdID, "failed", `{"error":"target_not_on_link"}`)
	row, err := q.GetWakeAttempt(ctx, attempt.ID)
	require.NoError(t, err)
	require.Equal(t, domain.WakeAttemptFailed, row.Status)
	require.Contains(t, row.Error, "target_not_on_link")
}

func TestCreateScheduleScope(t *testing.T) {
	ctx := context.Background()
	svc, conn, _ := newWakeTestService(t, testCfg(), &fakeLocalSender{}, nil)
	netID := seedNetwork(t, conn, "scoped", "192.168.30.0/24", "")
	devID := seedDevice(t, conn, "scoped-dev", "192.168.30.5", "00:11:22:33:46:12", &netID, "offline")
	scoped := context.WithValue(ctx, domain.ContextKeyUserScope, domain.Scope{NetworkIDs: []int64{999}})
	_, err := svc.CreateSchedule(scoped, domain.WakeScheduleInput{
		DeviceID: devID, CronExpr: "0 8 * * *", Timezone: "UTC",
	}, Actor{})
	require.ErrorIs(t, err, ErrDeviceOutOfScope)
}

func TestRequestExplicitCenterAndAgent(t *testing.T) {
	ctx := context.Background()
	local := &fakeLocalSender{target: LocalTarget{Interface: "eth0", SourceIP: net.ParseIP("192.168.1.10"), Broadcast: net.ParseIP("192.168.1.255")}}
	enq := &fakeEnqueuer{}
	svc, conn, _ := newWakeTestService(t, testCfg(), local, enq)
	devID := seedDevice(t, conn, "explicit", "192.168.1.64", "00:11:22:33:46:13", nil, "offline")
	attempt, err := svc.Request(ctx, devID, domain.WakeRequest{Sender: domain.WakeSenderCenter})
	require.NoError(t, err)
	require.Equal(t, domain.WakeSenderCenter, attempt.SenderKind)

	netID := seedNetwork(t, conn, "agent-explicit", "192.168.40.0/24", "agent-40")
	agentDev := seedDevice(t, conn, "agent-explicit-dev", "192.168.40.5", "00:11:22:33:46:14", &netID, "offline")
	_, err = conn.Exec(`INSERT INTO agent_status (agent_id, supported_commands, last_report_at) VALUES (?, ?, ?)`,
		"agent-40", "wake", time.Now().UTC())
	require.NoError(t, err)
	attempt, err = svc.Request(ctx, agentDev, domain.WakeRequest{Sender: domain.WakeSenderAgent})
	require.NoError(t, err)
	require.Equal(t, domain.WakeSenderAgent, attempt.SenderKind)
	require.Equal(t, "agent-40", enq.agentID)
}

func TestNormalizeConfig(t *testing.T) {
	got := normalizeConfig(config.WakeConfig{})
	require.Equal(t, 9, got.DefaultPort)
	require.Equal(t, 3, got.Repeat)
	require.Equal(t, 30, got.CooldownSeconds)
	require.Equal(t, 300, got.VerifyTimeoutSeconds)
	require.Equal(t, 300, got.AgentStaleSeconds)
}

func TestEnsureSchemaAddsAgentStatusColumn(t *testing.T) {
	conn, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Exec(`ALTER TABLE agent_status DROP COLUMN supported_commands`); err != nil {
		t.Skipf("SQLite build does not support DROP COLUMN: %v", err)
	}
	require.NoError(t, EnsureSchema(context.Background(), conn))
	has, err := columnExists(context.Background(), conn, "agent_status", "supported_commands")
	require.NoError(t, err)
	require.True(t, has)
}

func TestPayloadPortTypes(t *testing.T) {
	for _, v := range []interface{}{int(9), int32(9), int64(9), float64(9), "9"} {
		p, ok := payloadPort(v)
		require.True(t, ok, "value %T", v)
		require.Equal(t, 9, p)
	}
	_, ok := payloadPort("nope")
	require.False(t, ok)
	_, ok = payloadPort(struct{}{})
	require.False(t, ok)
}

func TestLocalSenderSendCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	target := LocalTarget{Interface: "loopback", SourceIP: net.ParseIP("127.0.0.1"), Broadcast: net.ParseIP("127.0.0.1")}
	mac, _ := net.ParseMAC("00:11:22:33:44:55")
	err := (SystemLocalSender{}).Send(ctx, target, mac, 9, 1)
	require.ErrorIs(t, err, context.Canceled)
}

func TestScheduleCRUDErrorsAndScope(t *testing.T) {
	ctx := context.Background()
	svc, conn, _ := newWakeTestService(t, testCfg(), &fakeLocalSender{}, nil)
	netID := seedNetwork(t, conn, "scope-net", "192.168.50.0/24", "")
	devID := seedDevice(t, conn, "scope-dev", "192.168.50.5", "00:11:22:33:47:01", &netID, "offline")

	_, err := svc.CreateSchedule(ctx, domain.WakeScheduleInput{DeviceID: devID, CronExpr: "bad", Timezone: "UTC"}, Actor{})
	require.ErrorIs(t, err, ErrInvalidCron)
	_, err = svc.CreateSchedule(ctx, domain.WakeScheduleInput{DeviceID: devID, CronExpr: "0 8 * * *", Timezone: "Mars/Base"}, Actor{})
	require.ErrorIs(t, err, ErrInvalidTimezone)
	_, err = svc.CreateSchedule(ctx, domain.WakeScheduleInput{DeviceID: 999, CronExpr: "0 8 * * *"}, Actor{})
	require.ErrorIs(t, err, ErrScheduleDevice)

	created, err := svc.CreateSchedule(ctx, domain.WakeScheduleInput{
		DeviceID: devID, CronExpr: "0 8 * * *", Timezone: "UTC",
	}, Actor{})
	require.NoError(t, err)
	scoped := context.WithValue(ctx, domain.ContextKeyUserScope, domain.Scope{NetworkIDs: []int64{999}})
	list, err := svc.ListSchedules(scoped, domain.Scope{NetworkIDs: []int64{999}})
	require.NoError(t, err)
	require.Empty(t, list)

	_, err = svc.UpdateSchedule(ctx, 999, domain.WakeScheduleInput{CronExpr: "0 8 * * *"}, Actor{})
	require.ErrorIs(t, err, ErrScheduleNotFound)
	require.ErrorIs(t, svc.DeleteSchedule(ctx, 999, Actor{}), ErrScheduleNotFound)
	_, err = svc.TriggerSchedule(ctx, 999, Actor{})
	require.ErrorIs(t, err, ErrScheduleNotFound)
	_, err = svc.UpdateSchedule(ctx, created.ID, domain.WakeScheduleInput{DeviceID: 999, CronExpr: "0 8 * * *"}, Actor{})
	require.Error(t, err)
	_, err = svc.UpdateSchedule(ctx, created.ID, domain.WakeScheduleInput{CronExpr: "bad"}, Actor{})
	require.ErrorIs(t, err, ErrInvalidCron)
}

func TestRequestNoSenderAndSendFailures(t *testing.T) {
	ctx := context.Background()
	// Center local send failure.
	svc, conn, _ := newWakeTestService(t, testCfg(), &fakeLocalSender{sendErr: errors.New("socket")}, nil)
	devID := seedDevice(t, conn, "send-fail", "192.168.1.65", "00:11:22:33:47:02", nil, "offline")
	_, err := svc.Request(ctx, devID, domain.WakeRequest{})
	require.ErrorIs(t, err, ErrSendFailed)

	// No network/agent and local off-link.
	noSender, conn2, _ := newWakeTestService(t, testCfg(), &fakeLocalSender{resolve: ErrNoSender}, nil)
	dev2 := seedDevice(t, conn2, "no-sender", "192.168.1.66", "00:11:22:33:47:03", nil, "offline")
	_, err = noSender.Request(ctx, dev2, domain.WakeRequest{Sender: domain.WakeSenderAgent})
	require.ErrorIs(t, err, ErrNoSender)

	// Agent enqueue failure.
	enq := &fakeEnqueuer{err: errors.New("queue")}
	agentSvc, conn3, _ := newWakeTestService(t, testCfg(), &fakeLocalSender{resolve: ErrNoSender}, enq)
	netID := seedNetwork(t, conn3, "enq-net", "192.168.60.0/24", "agent-60")
	dev3 := seedDevice(t, conn3, "enq-dev", "192.168.60.5", "00:11:22:33:47:04", &netID, "offline")
	_, err = conn3.Exec(`INSERT INTO agent_status (agent_id, supported_commands, last_report_at) VALUES (?, ?, ?)`,
		"agent-60", "wake", time.Now().UTC())
	require.NoError(t, err)
	_, err = agentSvc.Request(ctx, dev3, domain.WakeRequest{})
	require.ErrorIs(t, err, ErrSendFailed)
}

func TestUpdateConfigBranches(t *testing.T) {
	ctx := context.Background()
	svc, conn, _ := newWakeTestService(t, testCfg(), &fakeLocalSender{}, nil)
	devID := seedDevice(t, conn, "cfg-branches", "192.168.1.67", "00:11:22:33:47:05", nil, "offline")
	bad := "not-an-ip"
	_, err := svc.UpdateConfig(ctx, devID, domain.WakeConfigInput{BroadcastOverride: &bad}, Actor{})
	require.ErrorIs(t, err, ErrBroadcastInvalid)
	badPort := 70000
	_, err = svc.UpdateConfig(ctx, devID, domain.WakeConfigInput{Port: &badPort}, Actor{})
	require.ErrorIs(t, err, ErrPortInvalid)
	empty := ""
	disabled := false
	out, err := svc.UpdateConfig(ctx, devID, domain.WakeConfigInput{
		Enabled: &disabled, MACOverride: &empty, BroadcastOverride: &empty,
	}, Actor{})
	require.NoError(t, err)
	require.False(t, out.Enabled)
	require.Empty(t, out.MACOverride)
	require.Empty(t, out.BroadcastOverride)
	_, err = svc.UpdateConfig(ctx, 999, domain.WakeConfigInput{}, Actor{})
	require.ErrorIs(t, err, ErrDeviceNotFound)
}

func TestStatusNoSenderAndAgentAvailable(t *testing.T) {
	ctx := context.Background()
	noSender, conn, _ := newWakeTestService(t, testCfg(), &fakeLocalSender{resolve: ErrNoSender}, nil)
	devID := seedDevice(t, conn, "status-nosender", "192.168.1.68", "00:11:22:33:47:06", nil, "offline")
	st, err := noSender.Status(ctx, devID)
	require.NoError(t, err)
	require.False(t, st.Available)
	require.NotEmpty(t, st.Reason)

	enq := &fakeEnqueuer{}
	agentSvc, conn2, _ := newWakeTestService(t, testCfg(), &fakeLocalSender{resolve: ErrNoSender}, enq)
	netID := seedNetwork(t, conn2, "status-agent", "192.168.70.0/24", "agent-70")
	dev2 := seedDevice(t, conn2, "status-agent-dev", "192.168.70.5", "00:11:22:33:47:07", &netID, "offline")
	_, err = conn2.Exec(`INSERT INTO agent_status (agent_id, supported_commands, last_report_at) VALUES (?, ?, ?)`,
		"agent-70", "wake", time.Now().UTC())
	require.NoError(t, err)
	st, err = agentSvc.Status(ctx, dev2)
	require.NoError(t, err)
	require.True(t, st.Available)
	require.Equal(t, domain.WakeSenderAgent, st.SenderKind)
}

func TestNewServiceNilDB(t *testing.T) {
	_, err := NewService(context.Background(), nil, testCfg(), nil, nil, nil)
	require.Error(t, err)
}

func TestValidateCommandPayloadBranches(t *testing.T) {
	base := func() map[string]interface{} {
		return map[string]interface{}{"mac": "00:11:22:33:44:55", "ip": "192.168.1.50", "port": 9}
	}
	require.NoError(t, ValidateCommandPayload(base()))
	bad := base()
	bad["broadcast"] = "bad"
	require.ErrorIs(t, ValidateCommandPayload(bad), ErrBroadcastInvalid)
	bad = base()
	delete(bad, "mac")
	require.ErrorIs(t, ValidateCommandPayload(bad), ErrMACRequired)
	bad = base()
	bad["ip"] = "bad"
	require.ErrorIs(t, ValidateCommandPayload(bad), ErrIPInvalid)
	bad = base()
	bad["ip"] = "127.0.0.1"
	require.ErrorIs(t, ValidateCommandPayload(bad), ErrIPInvalid)
	bad = base()
	delete(bad, "port")
	require.ErrorIs(t, ValidateCommandPayload(bad), ErrPortInvalid)
	bad = base()
	bad["port"] = "9"
	require.NoError(t, ValidateCommandPayload(bad))
}

func TestScheduleOnceInvalidCronAndFailures(t *testing.T) {
	ctx := context.Background()
	local := &fakeLocalSender{target: LocalTarget{Interface: "eth0", SourceIP: net.ParseIP("192.168.1.10"), Broadcast: net.ParseIP("192.168.1.255")}}
	svc, conn, q := newWakeTestService(t, testCfg(), local, nil)

	// Invalid cron due row: recorded, never dispatched.
	badDev := seedDevice(t, conn, "bad-sched", "192.168.1.69", "00:11:22:33:48:01", nil, "offline")
	res, err := conn.Exec(`INSERT INTO wake_schedules (device_id, name, cron_expr, timezone, enabled, next_run_at)
		VALUES (?, 'bad', 'not a cron', 'UTC', 1, ?)`, badDev, time.Now().UTC().Add(-time.Minute))
	require.NoError(t, err)
	badID, _ := res.LastInsertId()
	svc.ScheduleOnce(ctx)
	badRow, err := q.GetWakeSchedule(ctx, badID)
	require.NoError(t, err)
	require.Contains(t, badRow.LastStatus, "invalid_cron")

	// Cooldown skip.
	coolDev := seedDevice(t, conn, "cool-sched", "192.168.1.70", "00:11:22:33:48:02", nil, "offline")
	_, err = svc.Request(ctx, coolDev, domain.WakeRequest{})
	require.NoError(t, err)
	res, err = conn.Exec(`INSERT INTO wake_schedules (device_id, name, cron_expr, timezone, enabled, next_run_at)
		VALUES (?, 'cool', '* * * * *', 'UTC', 1, ?)`, coolDev, time.Now().UTC().Add(-time.Minute))
	require.NoError(t, err)
	coolID, _ := res.LastInsertId()
	svc.ScheduleOnce(ctx)
	coolRow, err := q.GetWakeSchedule(ctx, coolID)
	require.NoError(t, err)
	require.Equal(t, "skipped_cooldown", coolRow.LastStatus)

	// No-MAC failure.
	failDev := seedDevice(t, conn, "fail-sched", "192.168.1.71", "", nil, "offline")
	res, err = conn.Exec(`INSERT INTO wake_schedules (device_id, name, cron_expr, timezone, enabled, next_run_at)
		VALUES (?, 'fail', '* * * * *', 'UTC', 1, ?)`, failDev, time.Now().UTC().Add(-time.Minute))
	require.NoError(t, err)
	failID, _ := res.LastInsertId()
	svc.ScheduleOnce(ctx)
	failRow, err := q.GetWakeSchedule(ctx, failID)
	require.NoError(t, err)
	require.Contains(t, failRow.LastStatus, "failed")
}

func TestValidateCommandPayload(t *testing.T) {
	require.NoError(t, ValidateCommandPayload(map[string]interface{}{
		"mac": "00:11:22:33:44:55", "ip": "192.168.1.50", "port": float64(9),
	}))
	require.Error(t, ValidateCommandPayload(map[string]interface{}{
		"mac": "00:11:22:33:44:55", "ip": "192.168.1.50", "port": float64(0),
	}))
	require.Error(t, ValidateCommandPayload(map[string]interface{}{
		"mac": "00:11:22:33:44:55", "ip": "not-an-ip", "port": float64(9),
	}))
}
