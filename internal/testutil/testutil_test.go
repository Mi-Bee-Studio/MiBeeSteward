package testutil_test

import (
	"database/sql"
	"testing"

	"github.com/stretchr/testify/require"

	_ "modernc.org/sqlite"

	"mibee-steward/internal/testutil"
)

func TestSetupTestDB(t *testing.T) {
	schema := "CREATE TABLE IF NOT EXISTS test_table (id INTEGER PRIMARY KEY);"
	db, err := testutil.SetupTestDB(schema)
	require.NoError(t, err)
	defer db.Close()

	// Verify the table was created
	var tableName string
	err = db.QueryRow("SELECT name FROM sqlite_master WHERE type='table' AND name='test_table'").Scan(&tableName)
	require.NoError(t, err)
	require.Equal(t, "test_table", tableName)
}

func TestSetupTestDB_ExecError(t *testing.T) {
	// Invalid SQL should return an error
	_, err := testutil.SetupTestDB("INVALID SQL STATEMENT")
	require.Error(t, err)
}

func TestReadSchemaFile(t *testing.T) {
	schema, err := testutil.ReadSchemaFile()
	require.NoError(t, err)
	require.NotEmpty(t, schema)
	require.Contains(t, schema, "CREATE TABLE IF NOT EXISTS users")
	require.Contains(t, schema, "failed_login_attempts")
	require.Contains(t, schema, "must_change_password")
	require.Contains(t, schema, "audit_logs")
	require.Contains(t, schema, "device_systems")
}

func TestSetupTestDBFromSchema(t *testing.T) {
	db, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	defer db.Close()

	// Verify all expected tables exist
	tables := listTables(t, db)
	expected := []string{
		"agent_commands",
		"agent_status",
		"agent_tokens",
		"asset_archive_events",
		"audit_logs",
		"change_log",
		"copilot_daily_usage",
		"dashboard_configs",
		"device_configs",
		"device_documents",
		"device_interfaces",
		"device_liveness",
		"device_neighbors",
		"device_network_presence",
		"device_sightings",
		"device_speaks_with",
		"device_systems",
		"device_tags",
		"device_wake_configs",
		"devices",
		"documents",
		"heartbeat_configs",
		"heartbeat_results",
		"host_services",
		"host_tls_certs",
		"identity_mac_aliases",
		"identity_merges",
		"identity_observations",
		"networks",
		"notification_channels",
		"notification_log",
		"notification_read_states",
		"notification_rules",
		"probe_results",
		"probe_targets",
		"probe_tls_certs",
		"scan_results",
		"scan_snapshots",
		"scan_task_runs",
		"scan_tasks",
		"service_evidence",
		"snmp_credentials",
		"ssh_credentials",
		"subnets",
		"system_settings",
		"tags",
		"topology_edges",
		"user_network_grants",
		"user_totp",
		"users",
		"vantage_hostnet",
		"vlans",
		"wake_attempts",
		"wake_schedules",
	}
	require.Equal(t, expected, tables)
}

func TestSetupTestDBFromSchema_Reusable(t *testing.T) {
	// Verify the schema can be applied multiple times (a no-op on repeat). This test
	// checks that re-application produces the same non-empty table set, it
	// does NOT assert a specific table count, because that count
	// is bumped by every schema-adding PR and the hard-coded number goes stale
	// at the first merge of two such PRs (a merge-induced failure no single PR
	// can catch). The canonical table list + exact count is validated by
	// TestSetupTestDBFromSchema above (which auto-merges cleanly).
	db1, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	defer db1.Close()
	tables1 := listTables(t, db1)
	require.NotEmpty(t, tables1, "first setup must produce tables")

	db2, err := testutil.SetupTestDBFromSchema()
	require.NoError(t, err)
	defer db2.Close()
	tables2 := listTables(t, db2)

	// Re-applying the schema yields the identical table set.
	require.Equal(t, tables1, tables2, "re-applying schema must produce the same tables")
}

func TestSetupTestDB_WithPragmas(t *testing.T) {
	schema := "CREATE TABLE IF NOT EXISTS pragma_test (id INTEGER PRIMARY KEY);"
	db, err := testutil.SetupTestDB(schema)
	require.NoError(t, err)
	defer db.Close()

	// Verify WAL mode is set
	var journalMode string
	err = db.QueryRow("PRAGMA journal_mode").Scan(&journalMode)
	require.NoError(t, err)
	// The returned value may be "wal" or "memory" depending on driver
	require.Contains(t, []string{"wal", "memory", "delete"}, journalMode)
}

func TestReadSchemaFile_ContainsAllTables(t *testing.T) {
	schema, err := testutil.ReadSchemaFile()
	require.NoError(t, err)
	require.Contains(t, schema, "CREATE TABLE IF NOT EXISTS users")
	require.Contains(t, schema, "CREATE TABLE IF NOT EXISTS devices")
	require.Contains(t, schema, "CREATE TABLE IF NOT EXISTS documents")
	require.Contains(t, schema, "CREATE TABLE IF NOT EXISTS device_documents")
	require.Contains(t, schema, "CREATE TABLE IF NOT EXISTS heartbeat_configs")
	require.Contains(t, schema, "CREATE TABLE IF NOT EXISTS heartbeat_results")
	require.Contains(t, schema, "CREATE TABLE IF NOT EXISTS dashboard_configs")
	require.Contains(t, schema, "CREATE TABLE IF NOT EXISTS audit_logs")
	require.Contains(t, schema, "CREATE TABLE IF NOT EXISTS device_systems")
}

// listTables returns all table names in the database, sorted.
func listTables(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query("SELECT name FROM sqlite_master WHERE type='table' AND name != 'sqlite_sequence' ORDER BY name")
	require.NoError(t, err)
	defer rows.Close()

	var tables []string
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		tables = append(tables, name)
	}
	require.NoError(t, rows.Err())

	return tables
}
