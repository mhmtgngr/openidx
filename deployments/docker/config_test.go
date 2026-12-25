// Package docker provides tests for production Docker configuration
package docker

import (
	"os"
	"strings"
	"testing"
)

// TestLoadProductionRoutesScript validates the production routes loading script
func TestLoadProductionRoutesScript(t *testing.T) {
	scriptPath := "load-production-routes.sh"

	content, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("Failed to read load-production-routes.sh: %v", err)
	}

	contentStr := string(content)

	// Validate shebang
	if !strings.HasPrefix(contentStr, "#!/bin/bash") {
		t.Error("Script should have bash shebang")
	}

	// Validate error handling
	if !strings.Contains(contentStr, "set -e") {
		t.Error("Script should use 'set -e' for error handling")
	}

	// Validate APISIX admin API
	if !strings.Contains(contentStr, "APISIX_ADMIN_URL") {
		t.Error("Missing APISIX_ADMIN_URL variable")
	}

	// Validate domain configuration
	if !strings.Contains(contentStr, "PRODUCTION_DOMAIN") {
		t.Error("Missing PRODUCTION_DOMAIN variable")
	}

	// Validate curl commands for API calls
	if strings.Count(contentStr, "curl -s") < 5 {
		t.Error("Script should make API calls via curl")
	}

	// Validate upstream creation
	if !strings.Contains(contentStr, "create_upstream") {
		t.Error("Should have upstream creation function")
	}

	// Validate route creation
	if !strings.Contains(contentStr, "create_route") {
		t.Error("Should have route creation function")
	}

	// Validate service creation
	if !strings.Contains(contentStr, "create_service") {
		t.Error("Should have service creation function")
	}

	// Validate CORS configuration
	if !strings.Contains(contentStr, "cors") {
		t.Error("Should configure CORS for production domain")
	}

	// Operational endpoints are CLOSED at the edge (task 0.4): one deny route,
	// no per-service public health routes.
	if !strings.Contains(contentStr, "create_route 'deny-health-metrics'") {
		t.Error("Should close /health, /ready and /metrics at the edge")
	}

	// Validate OIDC discovery route
	if !strings.Contains(contentStr, ".well-known") {
		t.Error("Should route OIDC discovery endpoints")
	}

	// Validate SCIM routes
	if strings.Count(contentStr, "scim") < 2 {
		t.Error("Should route SCIM endpoints")
	}
}

// TestProductionReadme validates production deployment documentation
func TestProductionReadme(t *testing.T) {
	readmePath := "README.PRODUCTION.md"

	content, err := os.ReadFile(readmePath)
	if err != nil {
		t.Fatalf("Failed to read README.PRODUCTION.md: %v", err)
	}

	contentStr := string(content)

	// Validate required sections
	requiredSections := []string{
		"## Prerequisites",
		// Scoped heading: the repo README owns the one general Quick Start;
		// this document's section is the production-specific path.
		"## Production Quick Start",
		"## Configuration",
		"## Deployment Steps",
		"## SSL Certificate Management",
		"## Service Access",
		"## Backup and Restore",
		"## Troubleshooting",
	}

	for _, section := range requiredSections {
		if !strings.Contains(contentStr, section) {
			t.Errorf("Missing required section: %s", section)
		}
	}

	// The one command, and no site's own name.
	if !strings.Contains(contentStr, "./scripts/prod-up.sh --domain") {
		t.Error("Documentation should start the install with prod-up.sh")
	}
	if strings.Contains(contentStr, "acme.example") {
		t.Error("Documentation should use openidx.example.com, not a real site's name")
	}

	// Validate security considerations
	if !strings.Contains(contentStr, "## Security Considerations") {
		t.Error("Missing security considerations section")
	}

	// Validate secrets generation
	if !strings.Contains(contentStr, "openssl") {
		t.Error("Should document secrets generation with openssl")
	}
}

// TestProductionFilesExist verifies all production files exist
func TestProductionFilesExist(t *testing.T) {
	requiredFiles := []string{
		"docker-compose.prod.yml",
		".env.production",
		"nginx/nginx.conf",
		"nginx/site.conf.template",
		"scripts/certbot-entrypoint.sh",
		"scripts/backup.sh",
		"load-production-routes.sh",
		"README.PRODUCTION.md",
	}

	for _, file := range requiredFiles {
		if _, err := os.Stat(file); os.IsNotExist(err) {
			t.Errorf("Required production file missing: %s", file)
		}
	}
}

// TestServicePortMappings validates service port mappings
func TestServicePortMappings(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Expected internal service ports
	expectedPorts := map[string]string{
		"identity-service":     "8001:8001",
		"governance-service":   "8002:8002",
		"provisioning-service": "8003:8003",
		"audit-service":        "8004:8004",
		"admin-api":            "8005:8005",
		"oauth-service":        "8006:8006",
		"access-service":       "8007:8007",
	}

	for service, port := range expectedPorts {
		if !strings.Contains(contentStr, port) {
			t.Errorf("Service %s should have port mapping %s", service, port)
		}
	}

	// Validate ports are only exposed on localhost
	if !strings.Contains(contentStr, "127.0.0.1:8001") {
		t.Error("Service ports should be bound to localhost only")
	}
}

// TestVolumeConfiguration validates persistent volume configuration
func TestVolumeConfiguration(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Validate volume definitions
	requiredVolumes := []string{
		"postgres_data:",
		"redis_data:",
		"elasticsearch_data:",
		"etcd_data:",
		"certbot_certs:",
	}

	for _, volume := range requiredVolumes {
		if !strings.Contains(contentStr, volume) {
			t.Errorf("Missing volume definition: %s", volume)
		}
	}

	// Validate backup volume path
	if !strings.Contains(contentStr, "POSTGRES_BACKUP_PATH") {
		t.Error("Should configure backup path for PostgreSQL")
	}
}

// TestResourceLimits validates resource limits are configured
func TestResourceLimits(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Validate resource limits section exists
	if !strings.Contains(contentStr, "deploy:") {
		t.Error("Production services should have deployment configuration")
	}

	if !strings.Contains(contentStr, "resources:") {
		t.Error("Production services should have resource limits")
	}

	// Validate memory limits exist
	if strings.Count(contentStr, "memory:") < 5 {
		t.Error("Services should have memory limits configured")
	}

	// Validate CPU limits exist
	if strings.Count(contentStr, "cpus:") < 5 {
		t.Error("Services should have CPU limits configured")
	}
}

// TestLoggingConfiguration validates logging configuration
func TestLoggingConfiguration(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Validate JSON file driver is used
	if !strings.Contains(contentStr, `driver: "json-file"`) {
		t.Error("Production services should use json-file log driver")
	}

	// Validate log rotation is configured
	if strings.Count(contentStr, "max-size") < 5 {
		t.Error("Services should have log size limits configured")
	}

	if strings.Count(contentStr, "max-file") < 5 {
		t.Error("Services should have log file count limits configured")
	}

	// Expected log size limit
	if !strings.Contains(contentStr, `"10m"`) {
		t.Error("Log files should be limited to 10m")
	}
}

// TestCORSEnabledForProductionDomain validates CORS configuration
func TestCORSEnabledForProductionDomain(t *testing.T) {
	scriptPath := "load-production-routes.sh"

	content, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("Failed to read load-production-routes.sh: %v", err)
	}

	contentStr := string(content)

	// Count CORS configuration occurrences
	corsCount := strings.Count(contentStr, "\"allow_origins\"")

	if corsCount < 5 {
		t.Errorf("Expected at least 5 CORS configurations, found %d", corsCount)
	}

	// Validate production domain is used for CORS
	if !strings.Contains(contentStr, "https://'$DOMAIN'") {
		t.Error("CORS should be configured for production domain")
	}
}

// TestHealthCheckEndpoints validates that service health endpoints are NOT
// published at the edge (global-scale plan task 0.4). They used to be: seven
// routes with `"plugins": {}` proxied /api/v1/<svc>/health and /oauth/health to
// the services, whose readiness handler pings every dependency and reports its
// status and latency. Probes and the scraper reach the containers directly;
// the internet gets 404 from the deny route (see routes_test.go).
func TestHealthCheckEndpoints(t *testing.T) {
	scriptPath := "load-production-routes.sh"

	content, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("Failed to read load-production-routes.sh: %v", err)
	}

	contentStr := string(content)

	for _, route := range []string{
		"health-identity", "health-governance", "health-provisioning",
		"health-audit", "health-admin", "health-oauth", "health-access",
	} {
		if strings.Contains(contentStr, "'"+route+"'") {
			t.Errorf("public health route %s must not be published: it exposes dependency status and lets a flood reach the data tier", route)
		}
	}
	if !strings.Contains(contentStr, "create_route 'deny-health-metrics'") {
		t.Error("deny-health-metrics route missing")
	}
}

// TestBackupSchedulerConfiguration validates backup scheduler
func TestBackupSchedulerConfiguration(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Validate backup scheduler service
	if !strings.Contains(contentStr, "backup-scheduler:") {
		t.Error("Missing backup-scheduler service")
	}

	// Validate cron configuration
	if !strings.Contains(contentStr, "BACKUP_SCHEDULE") {
		t.Error("Should configure backup schedule")
	}

	// Validate retention
	if !strings.Contains(contentStr, "BACKUP_RETENTION_DAYS") {
		t.Error("Should configure backup retention")
	}

	// Validate backup script mount
	if !strings.Contains(contentStr, "./scripts/backup.sh") {
		t.Error("Should mount backup script")
	}

	// Validate backup directory mount
	if !strings.Contains(contentStr, "/backups") {
		t.Error("Should mount backup directory")
	}
}

// TestScimConfiguration validates SCIM provisioning configuration
func TestScimConfiguration(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Validate SCIM bearer token
	if !strings.Contains(contentStr, "SCIM_BEARER_TOKEN") {
		t.Error("SCIM bearer token should be configured")
	}

	// Validate SCIM routes are defined
	scriptPath := "load-production-routes.sh"
	routesContent, _ := os.ReadFile(scriptPath)

	if !strings.Contains(string(routesContent), "/scim/v2/Users") {
		t.Error("SCIM user routes should be configured")
	}

	if !strings.Contains(string(routesContent), "/scim/v2/Groups") {
		t.Error("SCIM group routes should be configured")
	}
}

// TestProductionNetworkConfiguration validates network configuration
func TestProductionNetworkConfiguration(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Validate network section
	if !strings.Contains(contentStr, "networks:") {
		t.Error("Networks section should be defined")
	}

	// Validate bridge network
	if !strings.Contains(contentStr, "driver: bridge") {
		t.Error("Should use bridge network driver")
	}

	// Validate network name
	if !strings.Contains(contentStr, "openidx-prod") {
		t.Error("Should configure production network name")
	}
}

// TestACMEChallengeConfiguration validates Let's Encrypt ACME challenge
func TestACMEChallengeConfiguration(t *testing.T) {
	nginxConfPath := "nginx/site.conf.template"

	content, err := os.ReadFile(nginxConfPath)
	if err != nil {
		t.Fatalf("Failed to read nginx site configuration: %v", err)
	}

	contentStr := string(content)

	// Validate ACME challenge location
	if !strings.Contains(contentStr, "/.well-known/acme-challenge/") {
		t.Error("Missing ACME challenge location for Let's Encrypt")
	}

	// Validate webroot path
	if !strings.Contains(contentStr, "/var/www/certbot") {
		t.Error("Missing certbot webroot path")
	}

	// Validate compose file has certbot webroot volume
	composePath := "docker-compose.prod.yml"
	composeContent, _ := os.ReadFile(composePath)

	if !strings.Contains(string(composeContent), "certbot_webroot") {
		t.Error("Missing certbot webroot volume")
	}
}

// TestDemoAppsDisabled validates demo apps are disabled in production
func TestDemoAppsDisabled(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// Validate demo apps have restart: no or profiles
	demoApps := []string{
		"demo-app:",
		"simple-web:",
		"mailpit:",
	}

	for _, app := range demoApps {
		if !strings.Contains(contentStr, app) {
			continue // App might not be in file
		}

		// Find the app section and check restart policy or profile
		appIndex := strings.Index(contentStr, "\n  "+app) // the service, not a depends_on entry
		if appIndex > 0 {
			section := contentStr[appIndex : appIndex+200]
			if !strings.Contains(section, "restart: \"no\"") &&
				!strings.Contains(section, "profiles:") {
				t.Errorf("Demo app %s should be disabled in production", app)
			}
		}
	}
}
