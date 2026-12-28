package main

import (
	"slices"
	"testing"
)

func TestConfigValidateCollectionBounds(t *testing.T) {
	config := Config{
		HTTPAddress: ":8080", AdminUsername: "admin", DatabasePath: "/var/lib/monoops/monoops.db", DockerProxySocket: "/run/monoops-docker-proxy/docker.sock",
		SystemIntervalSeconds: 10, DockerStatsIntervalSeconds: 15,
		DockerDiscoveryIntervalSeconds: 30, MetricsRetentionDays: 30, VulnerabilityScanIntervalHours: 24,
		VulnscanInventoryPath: "/var/lib/monoops-vulnscan/inventory/inventory.json", VulnscanResultPath: "/var/lib/monoops-vulnscan/result/result.json",
		BackupJobsDir: "/var/lib/monoops-backup/jobs", BackupRunsDir: "/var/lib/monoops-backup/runs", UpdateRequestPath: "/var/lib/monoops-update/request/request.json", UpdateStatusPath: "/var/lib/monoops-update/status/status.json",
		HostRoot: "/",
	}
	if err := config.Validate(); err != nil {
		t.Fatalf("valid configuration rejected: %v", err)
	}
	tests := []struct {
		name   string
		change func(*Config)
	}{
		{"system interval too short", func(c *Config) { c.SystemIntervalSeconds = 4 }},
		{"Docker stats interval too long", func(c *Config) { c.DockerStatsIntervalSeconds = 301 }},
		{"Docker discovery interval too short", func(c *Config) { c.DockerDiscoveryIntervalSeconds = 9 }},
		{"retention too long", func(c *Config) { c.MetricsRetentionDays = 366 }},
		{"missing administrator username", func(c *Config) { c.AdminUsername = "" }},
		{"missing database path", func(c *Config) { c.DatabasePath = "" }},
		{"missing proxy socket", func(c *Config) { c.DockerProxySocket = "" }},
		{"administrator password too short", func(c *Config) { c.AdminPassword = "short" }},
		{"scan interval too short", func(c *Config) { c.VulnerabilityScanIntervalHours = 5 }},
		{"scan interval too long", func(c *Config) { c.VulnerabilityScanIntervalHours = 169 }},
		{"relative inventory path", func(c *Config) { c.VulnscanInventoryPath = "inventory.json" }},
		{"relative backup jobs directory", func(c *Config) { c.BackupJobsDir = "jobs" }},
		{"relative host root", func(c *Config) { c.HostRoot = "host" }},
		{"empty host root", func(c *Config) { c.HostRoot = "" }},
		{"relative EVE directory", func(c *Config) { c.EVEDirectories = []string{"/var/log/suricata", "suricata"} }},
		{"parent EVE directory", func(c *Config) { c.EVEDirectories = []string{"/var/log/../../etc"} }},
		{"whole machine as an EVE directory", func(c *Config) { c.EVEDirectories = []string{"/"} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			invalid := config
			test.change(&invalid)
			if err := invalid.Validate(); err == nil {
				t.Fatal("expected invalid configuration to be rejected")
			}
		})
	}
}

func TestBootstrapAdminPassword(t *testing.T) {
	if password, isDefault := (Config{}).BootstrapAdminPassword(); password != "admin" || !isDefault {
		t.Fatalf("empty configuration = (%q, %v), want default admin password", password, isDefault)
	}
	configured := Config{AdminPassword: "a-strong-configured-password"}
	if password, isDefault := configured.BootstrapAdminPassword(); password != configured.AdminPassword || isDefault {
		t.Fatalf("configured password = (%q, %v), want configured value", password, isDefault)
	}
}

func TestDefaultRetentionIsSevenDays(t *testing.T) {
	t.Setenv("MONOOPS_ADMIN_PASSWORD", "")
	config, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if config.MetricsRetentionDays != 7 {
		t.Fatalf("default retention = %d days, want 7", config.MetricsRetentionDays)
	}
}

func TestPowerActionsAreDisabledByDefault(t *testing.T) {
	t.Chdir(t.TempDir()) // no manager.yaml from the repository
	config, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if config.PowerActionsEnabled {
		t.Fatal("power actions must be disabled unless explicitly enabled")
	}
	t.Setenv("MONOOPS_POWER_ACTIONS_ENABLED", "true")
	if config, err = LoadConfig(); err != nil || !config.PowerActionsEnabled {
		t.Fatalf("LoadConfig = (%v, %v), want power actions enabled", config.PowerActionsEnabled, err)
	}
}

func TestDockerActionsAreDisabledByDefault(t *testing.T) {
	t.Chdir(t.TempDir())
	config, err := LoadConfig()
	if err != nil || config.DockerActionsEnabled {
		t.Fatalf("LoadConfig = (%v, %v), want container actions disabled", config.DockerActionsEnabled, err)
	}
	t.Setenv("MONOOPS_DOCKER_ACTIONS_ENABLED", "true")
	if config, err = LoadConfig(); err != nil || !config.DockerActionsEnabled {
		t.Fatalf("LoadConfig = (%v, %v), want container actions enabled", config.DockerActionsEnabled, err)
	}
}

func TestSystemPreferencesAreDisabledByDefault(t *testing.T) {
	t.Chdir(t.TempDir())
	config, err := LoadConfig()
	if err != nil || config.SystemPreferencesEnabled {
		t.Fatalf("LoadConfig = (%v, %v), want system preferences disabled", config.SystemPreferencesEnabled, err)
	}
	t.Setenv("MONOOPS_SYSTEM_PREFERENCES_ENABLED", "true")
	if config, err = LoadConfig(); err != nil || !config.SystemPreferencesEnabled {
		t.Fatalf("LoadConfig = (%v, %v), want system preferences enabled", config.SystemPreferencesEnabled, err)
	}
}

func TestSecretsKeyPath(t *testing.T) {
	if got := (Config{SecretsKeyFile: "/etc/key"}).SecretsKeyPath("/run/credentials/x"); got != "/etc/key" {
		t.Fatalf("configured file = %q", got)
	}
	if got := (Config{}).SecretsKeyPath("/run/credentials/monoops.service"); got != "/run/credentials/monoops.service/monoops-secrets-key" {
		t.Fatalf("systemd credential = %q", got)
	}
	if got := (Config{}).SecretsKeyPath(""); got != "" {
		t.Fatalf("no key = %q, want empty", got)
	}
}

func TestConfigValidateWebAuthn(t *testing.T) {
	base := Config{
		HTTPAddress: ":8080", AdminUsername: "admin", DatabasePath: "/var/lib/monoops/monoops.db", DockerProxySocket: "/run/monoops-docker-proxy/docker.sock",
		SystemIntervalSeconds: 10, DockerStatsIntervalSeconds: 15,
		DockerDiscoveryIntervalSeconds: 30, MetricsRetentionDays: 30, VulnerabilityScanIntervalHours: 24,
		VulnscanInventoryPath: "/var/lib/monoops-vulnscan/inventory/inventory.json", VulnscanResultPath: "/var/lib/monoops-vulnscan/result/result.json",
		BackupJobsDir: "/var/lib/monoops-backup/jobs", BackupRunsDir: "/var/lib/monoops-backup/runs", UpdateRequestPath: "/var/lib/monoops-update/request/request.json", UpdateStatusPath: "/var/lib/monoops-update/status/status.json",
		HostRoot:       "/",
		WebAuthnRPName: "MonoOps",
	}
	tests := []struct {
		name    string
		rpID    string
		origins []string
		valid   bool
	}{
		{"off", "", nil, true},
		{"domain and origin", "monoops.example", []string{"https://monoops.example:8443"}, true},
		{"subdomain origin", "example.org", []string{"https://manager.example.org"}, true},
		{"localhost over HTTP", "localhost", []string{"http://localhost:5173"}, true},
		{"origins without domain", "", []string{"https://monoops.example"}, false},
		{"IP address", "192.168.1.10", []string{"https://192.168.1.10"}, false},
		{"URL as domain", "https://monoops.example", []string{"https://monoops.example"}, false},
		{"no origin", "monoops.example", nil, false},
		{"other domain", "monoops.example", []string{"https://evil.example"}, false},
		{"suffix without dot", "monoops.example", []string{"https://mymonoops.example"}, false},
		{"plain HTTP", "monoops.example", []string{"http://monoops.example"}, false},
		{"origin with a path", "monoops.example", []string{"https://monoops.example/app"}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := base
			config.WebAuthnRPID, config.WebAuthnOrigins = test.rpID, test.origins
			if err := config.Validate(); (err == nil) != test.valid {
				t.Fatalf("Validate() = %v, want valid %v", err, test.valid)
			}
		})
	}
}

func TestUpdatesAreEnabledByDefault(t *testing.T) {
	t.Chdir(t.TempDir())
	config, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !config.UpdateCheckEnabled || !config.SelfUpdateEnabled {
		t.Errorf("checks %v, updates %v", config.UpdateCheckEnabled, config.SelfUpdateEnabled)
	}
	t.Setenv("MONOOPS_UPDATE_CHECK_ENABLED", "false")
	t.Setenv("MONOOPS_SELF_UPDATE_ENABLED", "false")
	if config, err = LoadConfig(); err != nil || config.UpdateCheckEnabled || config.SelfUpdateEnabled {
		t.Errorf("both must be switchable: %+v, %v", config, err)
	}
	config.UpdateRequestPath = "request.json"
	if config.Validate() == nil {
		t.Error("a relative path must be refused")
	}
}

func TestHostRootTellsAContainerApart(t *testing.T) {
	t.Chdir(t.TempDir()) // no manager.yaml from the repository
	for value, want := range map[string]struct {
		root        string
		inContainer bool
	}{
		"":       {"/", false},
		"/":      {"/", false},
		"//":     {"/", false},
		"/host":  {"/host", true},
		"/host/": {"/host", true},
	} {
		t.Setenv("MONOOPS_HOST_ROOT", value)
		config, err := LoadConfig()
		if err != nil {
			t.Fatalf("%q: %v", value, err)
		}
		if config.HostRoot != want.root || config.InContainer() != want.inContainer {
			t.Errorf("%q: root %q, in a container %v; want %q, %v", value, config.HostRoot, config.InContainer(), want.root, want.inContainer)
		}
	}
}

func TestTheMachineAdministratorOpensTheSuricataInputs(t *testing.T) {
	t.Chdir(t.TempDir()) // no manager.yaml from the repository
	config, err := LoadConfig()
	if err != nil || !slices.Equal(config.EVEDirectories, []string{"/var/log/suricata"}) || config.SyslogEnabled {
		t.Fatalf("default = (%q, %v, %v), want the directory of Suricata and no port", config.EVEDirectories, config.SyslogEnabled, err)
	}
	t.Setenv("MONOOPS_SECURITY_EVE_DIRECTORIES", "/srv/suricata /var/log/ids")
	t.Setenv("MONOOPS_SECURITY_SYSLOG_ENABLED", "true")
	config, err = LoadConfig()
	if err != nil || !slices.Equal(config.EVEDirectories, []string{"/srv/suricata", "/var/log/ids"}) || !config.SyslogEnabled {
		t.Fatalf("environment = (%q, %v, %v)", config.EVEDirectories, config.SyslogEnabled, err)
	}
	t.Setenv("MONOOPS_SECURITY_EVE_DIRECTORIES", "/")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("the whole machine is opened")
	}
}
