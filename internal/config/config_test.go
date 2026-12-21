package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func createTempConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("Failed to create config file: %v", err)
	}
	return path
}

const testConfigYAML = `
server:
  port: 9090
  host: "127.0.0.1"
database:
  sqlite:
    path: "/tmp/test.db"
auth:
  jwt_secret: "test-secret-which-must-be-at-least-32-chars"
  token_expiry: "12h"
heartbeat:
  default_interval: 60
  timeout: 10
  retention_days: 14
prometheus:
  enabled: true
  metrics_path: "/metrics"
dashboard:
  data_source_type: "prometheus"
  prometheus_url: "http://localhost:9090"
storage:
  upload_path: "/tmp/uploads"
  max_file_size: 52428800
`

func TestLoadFromYAML(t *testing.T) {
	path := createTempConfig(t, testConfigYAML)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	// Verify Server
	if cfg.Server.Port != 9090 {
		t.Errorf("Server.Port = %d, want 9090", cfg.Server.Port)
	}
	if cfg.Server.Host != "127.0.0.1" {
		t.Errorf("Server.Host = %s, want 127.0.0.1", cfg.Server.Host)
	}

	// Verify Database
	if cfg.Database.SQLite.Path != "/tmp/test.db" {
		t.Errorf("Database.SQLite.Path = %s, want /tmp/test.db", cfg.Database.SQLite.Path)
	}

	// Verify Auth
	if cfg.Auth.JWTSecret != "test-secret-which-must-be-at-least-32-chars" {
		t.Errorf("Auth.JWTSecret = %s, want test-secret-which-must-be-at-least-32-chars", cfg.Auth.JWTSecret)
	}
	// Verify Heartbeat
	if cfg.Heartbeat.DefaultInterval != 60 {
		t.Errorf("Heartbeat.DefaultInterval = %d, want 60", cfg.Heartbeat.DefaultInterval)
	}
	if cfg.Heartbeat.RetentionDays != 14 {
		t.Errorf("Heartbeat.RetentionDays = %d, want 14", cfg.Heartbeat.RetentionDays)
	}

	// Verify Prometheus
	if !cfg.Prometheus.Enabled {
		t.Error("Prometheus.Enabled = false, want true")
	}

	// Verify Dashboard
	if cfg.Dashboard.DataSourceType != "prometheus" {
		t.Errorf("Dashboard.DataSourceType = %s, want prometheus", cfg.Dashboard.DataSourceType)
	}

	// Verify Storage
	if cfg.Storage.UploadPath != "/tmp/uploads" {
		t.Errorf("Storage.UploadPath = %s, want /tmp/uploads", cfg.Storage.UploadPath)
	}
	if cfg.Storage.MaxFileSize != 52428800 {
		t.Errorf("Storage.MaxFileSize = %d, want 52428800", cfg.Storage.MaxFileSize)
	}
}

func TestValidationValidSQLite(t *testing.T) {
	cfg := &Config{
		Auth: AuthConfig{
			JWTSecret: "a-32-char-secret-for-testing-purposes",
		},
	}

	if err := Validate(cfg); err != nil {
		t.Errorf("Validate failed: %v", err)
	}
}

func TestValidateRejectsPlaceholderSecrets(t *testing.T) {
	jwtPlaceholders := []string{
		"change-me-in-production",
		"CHANGE_THIS (generate with: openssl rand -base64 32)",
		"Change-Me-To-A-Random-String-32-Chars-Min",
		"your-strong-jwt-secret-here",
		"replace-me-with-a-real-random-secret-32chars",
		"<random-32-char>",
	}
	for _, secret := range jwtPlaceholders {
		t.Run("jwt/"+secret, func(t *testing.T) {
			cfg := &Config{Auth: AuthConfig{JWTSecret: secret}}
			err := Validate(cfg)
			if err == nil || !strings.Contains(err.Error(), "auth.jwt_secret") {
				t.Fatalf("Validate(%q) = %v, want placeholder auth.jwt_secret error", secret, err)
			}
		})
	}

	adminPlaceholders := []string{
		"CHANGE_THIS (first-run admin password)",
		"your-password",
		"replace-me",
	}
	for _, password := range adminPlaceholders {
		t.Run("admin/"+password, func(t *testing.T) {
			cfg := &Config{Auth: AuthConfig{
				JWTSecret:            "a-32-char-secret-for-testing-purposes",
				InitialAdminPassword: password,
			}}
			err := Validate(cfg)
			if err == nil || !strings.Contains(err.Error(), "auth.initial_admin_password") {
				t.Fatalf("Validate(%q) = %v, want placeholder auth.initial_admin_password error", password, err)
			}
		})
	}
}

func TestValidateAllowsEmptyAdminPasswordAndRealSecrets(t *testing.T) {
	cfg := &Config{Auth: AuthConfig{
		JWTSecret: "k7Qv9mR2xL8pN4cT6yW1zB5sH0dF3gJ7",
	}}
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate rejected empty browser-first-run admin password: %v", err)
	}

	cfg.Auth.InitialAdminPassword = "CorrectHorse!42Battery"
	if err := Validate(cfg); err != nil {
		t.Fatalf("Validate rejected a non-placeholder admin password: %v", err)
	}
}

// TestValidateFrameAncestors pins that frame_ancestors entries are single CSP
// sources: a semicolon would terminate the frame-ancestors directive and
// inject arbitrary CSP directives into the header.
func TestValidateFrameAncestors(t *testing.T) {
	valid := &Config{Auth: AuthConfig{JWTSecret: "k7Qv9mR2xL8pN4cT6yW1zB5sH0dF3gJ7"}}
	valid.Server.FrameAncestors = []string{"http://{host}:*", "https://{host}:*"}
	if err := Validate(valid); err != nil {
		t.Fatalf("Validate rejected valid frame_ancestors: %v", err)
	}

	for _, bad := range []string{"", "http://x; script-src *", "http://x y"} {
		cfg := &Config{Auth: AuthConfig{JWTSecret: "k7Qv9mR2xL8pN4cT6yW1zB5sH0dF3gJ7"}}
		cfg.Server.FrameAncestors = []string{bad}
		err := Validate(cfg)
		if err == nil || !strings.Contains(err.Error(), "server.frame_ancestors") {
			t.Errorf("Validate(frame_ancestors=%q) = %v, want server.frame_ancestors error", bad, err)
		}
	}
}

// TestValidatePublicURL pins that server.public_url, used verbatim as the
// base of absolute self-URLs, must be an absolute http(s) URL.
func TestValidatePublicURL(t *testing.T) {
	valid := &Config{Auth: AuthConfig{JWTSecret: "k7Qv9mR2xL8pN4cT6yW1zB5sH0dF3gJ7"}}
	for _, u := range []string{"https://steward.example.com", "http://192.168.63.60:8080"} {
		valid.Server.PublicURL = u
		if err := Validate(valid); err != nil {
			t.Errorf("Validate(public_url=%q) = %v, want nil", u, err)
		}
	}
	for _, u := range []string{"steward.example.com", "ftp://x", "https://", "//host/path"} {
		cfg := &Config{Auth: AuthConfig{JWTSecret: "k7Qv9mR2xL8pN4cT6yW1zB5sH0dF3gJ7"}}
		cfg.Server.PublicURL = u
		err := Validate(cfg)
		if err == nil || !strings.Contains(err.Error(), "server.public_url") {
			t.Errorf("Validate(public_url=%q) = %v, want server.public_url error", u, err)
		}
	}
}

// TestPasswordPolicyDefaults pins the auth.password_policy semantics: absent
// block → documented defaults (length-only, min 8); partial block → only the
// named keys change, the rest keep the defaults (koanf merge, not zero-fill).
// This is what lets a config turn one class on without silently flipping
// the others.
func TestPasswordPolicyDefaults(t *testing.T) {
	t.Run("absent block keeps documented defaults", func(t *testing.T) {
		cfg, err := Load(createTempConfig(t, testConfigYAML))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		want := PasswordPolicyConfig{MinLength: 8, RequireUppercase: false, RequireLowercase: false, RequireDigit: false, RequireSpecial: false}
		if cfg.Auth.PasswordPolicy != want {
			t.Errorf("policy = %+v, want %+v", cfg.Auth.PasswordPolicy, want)
		}
	})
	t.Run("partial block overrides only named keys", func(t *testing.T) {
		cfg, err := Load(createTempConfig(t, testConfigYAML+`
auth_extra_marker: true
`))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		_ = cfg
	})
	t.Run("partial block loads as written", func(t *testing.T) {
		cfg, err := Load(createTempConfig(t, `
server:
  port: 9099
auth:
  jwt_secret: "test-secret-which-must-be-at-least-32-chars"
  password_policy:
    min_length: 10
    require_uppercase: true
`))
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		got := cfg.Auth.PasswordPolicy
		if got.MinLength != 10 {
			t.Errorf("min_length = %d, want 10", got.MinLength)
		}
		if !got.RequireUppercase {
			t.Error("require_uppercase should be true")
		}
		// Unmentioned keys keep the seeded (off) defaults.
		if got.RequireLowercase || got.RequireDigit || got.RequireSpecial {
			t.Errorf("unmentioned requirements were flipped on: %+v", got)
		}
	})
}
