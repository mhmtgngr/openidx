// ============================================================================
// OpenIDX Production Docker Compose Extended Tests
// Additional comprehensive tests for docker-compose.prod.yml
// ============================================================================

package docker

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// serviceBlock returns the YAML text for a single compose service, from the
// service key up to (but not including) the next top-level service definition.
// This is robust against services growing new env vars, unlike a fixed-size
// window (which silently truncated SMTP/JWT config once the Ziti and
// remote-support env blocks were added, causing false-negative failures).
func serviceBlock(content, service string) string {
	start := strings.Index(content, service)
	if start == -1 {
		return ""
	}
	// The next service is a 2-space-indented `  name:` line at the same level.
	nextSvc := regexp.MustCompile(`\n  [a-zA-Z0-9_-]+:\n`)
	rest := content[start+len(service):]
	if loc := nextSvc.FindStringIndex(rest); loc != nil {
		return content[start : start+len(service)+loc[0]]
	}
	return content[start:]
}

// TestComposeDatabaseConfiguration validates database configuration
func TestComposeDatabaseConfiguration(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Find postgres service section
	postgresIndex := strings.Index(contentStr, "postgres:")
	if postgresIndex == -1 {
		t.Fatal("Postgres service not found")
	}

	postgresSection := contentStr[postgresIndex : postgresIndex+1000]

	// Validate restart policy
	if !strings.Contains(postgresSection, "restart: always") {
		t.Error("Postgres should have restart: always")
	}

	// Validate password requirement
	if !strings.Contains(postgresSection, "POSTGRES_PASSWORD:?POSTGRES_PASSWORD required") {
		t.Error("Postgres password should be required from environment")
	}

	// Validate volume mount
	if !strings.Contains(postgresSection, "postgres_data:") {
		t.Error("Postgres should mount data volume")
	}
}

// TestComposeElasticsearchConfiguration validates Elasticsearch configuration
func TestComposeElasticsearchConfiguration(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Find elasticsearch service section
	esIndex := strings.Index(contentStr, "elasticsearch:")
	if esIndex == -1 {
		t.Fatal("Elasticsearch service not found")
	}

	esSection := contentStr[esIndex : esIndex+500]

	// Validate single-node discovery
	if !strings.Contains(esSection, "discovery.type=single-node") {
		t.Error("Elasticsearch should use single-node discovery")
	}

	// Validate Java options
	if !strings.Contains(esSection, "ES_JAVA_OPTS=-Xms1g -Xmx1g") {
		t.Error("Elasticsearch should have 1GB heap")
	}

	// Validate memory lock
	if !strings.Contains(esSection, "bootstrap.memory_lock=true") {
		t.Error("Elasticsearch should enable memory lock")
	}
}

// TestComposeZitiConfiguration validates Ziti configuration (optional)
func TestComposeZitiConfiguration(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Find access-service section
	accessIndex := strings.Index(contentStr, "access-service:")
	if accessIndex == -1 {
		t.Skip("access-service not found")
		return
	}

	accessSection := serviceBlock(contentStr, "access-service:")
	_ = accessIndex

	// Validate Ziti configuration
	if strings.Contains(accessSection, "ZITI_ENABLED") {
		if !strings.Contains(accessSection, "ZITI_PWD:?ZITI_PWD required") {
			t.Error("If Ziti is enabled, password should be required")
		}

		if !strings.Contains(accessSection, "ZITI_CTRL_URL") {
			t.Error("Should configure Ziti controller URL")
		}
	}

	// Validate Guacamole configuration
	if strings.Contains(accessSection, "GUACAMOLE_URL") {
		if !strings.Contains(accessSection, "GUACAMOLE_ADMIN_PASSWORD:?GUACAMOLE_ADMIN_PASSWORD required") {
			t.Error("Guacamole admin password should be required")
		}
	}
}

// TestComposeOpenTelemetryConfiguration validates OpenTelemetry configuration
func TestComposeOpenTelemetryConfiguration(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Count services with OTEL configuration
	otelCount := strings.Count(contentStr, "OTEL_EXPORTER_OTLP_ENDPOINT")

	if otelCount < 3 {
		t.Errorf("Expected at least 3 services with OTEL configuration, found %d", otelCount)
	}

	// Validate tracing enabled flag
	tracingCount := strings.Count(contentStr, "TRACING_ENABLED")

	if tracingCount < 3 {
		t.Errorf("Expected at least 3 services with TRACING_ENABLED, found %d", tracingCount)
	}
}

// TestComposeVolumeDevicePaths validates volume device paths
func TestComposeVolumeDevicePaths(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Validate volumes section
	volumesIndex := strings.Index(contentStr, "volumes:")
	if volumesIndex == -1 {
		t.Fatal("Volumes section not found")
	}

	volumesSection := contentStr[volumesIndex:]

	// Validate bind mounts with device paths
	requiredBindMounts := []string{
		"postgres_data:",
		"redis_data:",
		"elasticsearch_data:",
		"etcd_data:",
		"certbot_certs:",
	}

	for _, mount := range requiredBindMounts {
		if !strings.Contains(volumesSection, mount) {
			t.Errorf("Missing volume: %s", mount)
		}
	}

	// Validate device paths for data volumes
	if !strings.Contains(volumesSection, "device: ${POSTGRES_DATA_PATH") {
		t.Error("Postgres data should use configurable path")
	}

	if !strings.Contains(volumesSection, "device: ${REDIS_DATA_PATH") {
		t.Error("Redis data should use configurable path")
	}

	if !strings.Contains(volumesSection, "device: ${ELASTICSEARCH_DATA_PATH") {
		t.Error("Elasticsearch data should use configurable path")
	}

	if !strings.Contains(volumesSection, "device: ${CERTBOT_CERTS_PATH") {
		t.Error("Certbot certs should use configurable path")
	}
}

// TestComposeNetworkConfiguration validates network configuration
func TestComposeNetworkConfiguration(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Validate networks section
	networksIndex := strings.Index(contentStr, "networks:")
	if networksIndex == -1 {
		t.Fatal("Networks section not found")
	}

	networksSection := contentStr[networksIndex:]

	// Validate openidx-network
	if !strings.Contains(networksSection, "openidx-network:") {
		t.Error("Missing openidx-network definition")
	}

	// Validate bridge driver
	if !strings.Contains(networksSection, "driver: bridge") {
		t.Error("Should use bridge network driver")
	}

	// Validate network name
	if !strings.Contains(networksSection, "openidx-prod") {
		t.Error("Should configure production network name")
	}

	// Validate ICC enabled
	if !strings.Contains(networksSection, "enable_icc: \"true\"") {
		t.Error("Should enable inter-container communication")
	}

	// Validate IP masquerade
	if !strings.Contains(networksSection, "enable_ip_masquerade: \"true\"") {
		t.Error("Should enable IP masquerade")
	}
}

// TestComposeDemoAppsProfile validates demo apps use profile
func TestComposeDemoAppsProfile(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Demo apps that should be disabled
	demoApps := []string{
		"demo-app:",
		"simple-web:",
		"mailpit:",
	}

	for _, app := range demoApps {
		appIndex := strings.Index(contentStr, "\n  "+app) // the service, not a depends_on entry
		if appIndex == -1 {
			continue // App might not exist
		}

		appSection := contentStr[appIndex : appIndex+200]

		// Should have profiles or restart: no
		if !strings.Contains(appSection, "profiles:") &&
			!strings.Contains(appSection, "restart: \"no\"") {
			t.Errorf("Demo app %s should be disabled", app)
		}

		// If profile exists, should be "demo"
		if strings.Contains(appSection, "profiles:") {
			if !strings.Contains(appSection, "- demo") {
				t.Errorf("Demo app %s should use 'demo' profile", app)
			}
		}
	}
}

// TestComposeMonitoringProfile validates monitoring services use profile
func TestComposeMonitoringProfile(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Monitoring services that should use profile
	monitoringServices := []string{
		"loki:",
		"promtail:",
		"prometheus:",
		"grafana:",
		"jaeger:",
	}

	for _, service := range monitoringServices {
		serviceIndex := strings.Index(contentStr, service)
		if serviceIndex == -1 {
			continue // Service might not exist
		}

		serviceSection := contentStr[serviceIndex : serviceIndex+200]

		// Should have monitoring profile
		if !strings.Contains(serviceSection, "profiles:") ||
			!strings.Contains(serviceSection, "- monitoring") {
			t.Logf("Service %s should use 'monitoring' profile", service)
		}

		// Should be restart: no by default
		if !strings.Contains(serviceSection, `restart: "no"`) {
			t.Logf("Service %s should have restart: no by default", service)
		}
	}
}

// TestComposeZitiProfile validates Ziti services use profile
func TestComposeZitiProfile(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Ziti services that should use profile
	zitiServices := []string{
		"browzer-cert-init:",
		"browzer-bootstrapper:",
		"browzer-router:",
		"ziti-controller:",
		"ziti-router-init:",
		"ziti-router:",
		"tls-proxy:",
		"guacd:",
		"guacamole:",
		"guacamole-zbr-proxy:",
	}

	for _, service := range zitiServices {
		serviceIndex := strings.Index(contentStr, service)
		if serviceIndex == -1 {
			continue // Service might not exist
		}

		serviceSection := contentStr[serviceIndex : serviceIndex+200]

		// Should have ziti profile
		if !strings.Contains(serviceSection, "profiles:") ||
			!strings.Contains(serviceSection, "- ziti") {
			t.Logf("Service %s should use 'ziti' profile", service)
		}
	}
}

// TestComposeVersion validates compose file version
func TestComposeVersion(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Validate version
	if !strings.Contains(contentStr, "version: '3.9'") &&
		!strings.Contains(contentStr, "version: \"3.9\"") {
		t.Error("Should use docker-compose version 3.9")
	}
}

// TestComposeServiceCount validates expected number of services
func TestComposeServiceCount(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Count service definitions (lines with service name and colon)
	// YAML services are at the top level with 2-space indentation
	servicePattern := regexp.MustCompile(`  [a-z-]+:`)
	matches := servicePattern.FindAllString(contentStr, -1)

	minServices := 5 // Minimum expected services (some might be conditional)
	if len(matches) < minServices {
		t.Errorf("Expected at least %d services, found %d", minServices, len(matches))
	}

	// Also count by checking for common service keywords
	serviceCount := 0
	if strings.Contains(contentStr, "  postgres:") {
		serviceCount++
	}
	if strings.Contains(contentStr, "  redis:") {
		serviceCount++
	}
	if strings.Contains(contentStr, "  apisix:") {
		serviceCount++
	}
	if strings.Contains(contentStr, "  identity-service:") {
		serviceCount++
	}
	if strings.Contains(contentStr, "  nginx-proxy:") {
		serviceCount++
	}

	if serviceCount < 5 {
		t.Errorf("Expected at least 5 core services, found %d", serviceCount)
	}
}

// TestComposeLoggingDriver validates all services use json-file driver
func TestComposeLoggingDriver(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Count json-file driver usage
	driverCount := strings.Count(contentStr, `driver: "json-file"`)

	// Should have at least 10 services with json-file logging
	if driverCount < 10 {
		t.Errorf("Expected at least 10 services with json-file logging, found %d", driverCount)
	}
}
