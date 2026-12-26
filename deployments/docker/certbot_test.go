// ============================================================================
// OpenIDX Production Certbot Tests
// Tests for certbot-entrypoint.sh script validation
// ============================================================================

package docker

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestCertbotEmailConfiguration validates email configuration
func TestCertbotEmailConfiguration(t *testing.T) {
	scriptPath := "scripts/certbot-entrypoint.sh"

	content, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("Failed to read certbot-entrypoint.sh: %v", err)
	}

	contentStr := string(content)

	// Validate CERTBOT_EMAIL variable
	if !strings.Contains(contentStr, "CERTBOT_EMAIL") {
		t.Error("Missing CERTBOT_EMAIL variable")
	}

	// Validate --email flag usage
	if !strings.Contains(contentStr, "--email") {
		t.Error("Script should use --email flag for certbot")
	}

	// Validate --agree-tos flag
	if !strings.Contains(contentStr, "--agree-tos") {
		t.Error("Script should auto-agree to Let's Encrypt TOS")
	}

	// Validate non-interactive mode
	if !strings.Contains(contentStr, "--non-interactive") {
		t.Error("Script should run in non-interactive mode")
	}
}

// TestCertbotWebrootConfiguration validates webroot authentication
func TestCertbotWebrootConfiguration(t *testing.T) {
	scriptPath := "scripts/certbot-entrypoint.sh"

	content, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("Failed to read certbot-entrypoint.sh: %v", err)
	}

	contentStr := string(content)

	// Validate webroot path
	if !strings.Contains(contentStr, "--webroot") {
		t.Error("Should use webroot authentication method")
	}

	if !strings.Contains(contentStr, "--webroot-path") {
		t.Error("Should specify webroot path")
	}

	// Validate webroot variable
	if !strings.Contains(contentStr, "WEBROOT=") {
		t.Error("Should define WEBROOT variable")
	}

	// Validate default webroot
	if !strings.Contains(contentStr, "/var/www/certbot") {
		t.Error("Should use /var/www/certbot as webroot")
	}
}

// TestCertbotStagingMode validates staging environment support
func TestCertbotStagingMode(t *testing.T) {
	scriptPath := "scripts/certbot-entrypoint.sh"

	content, err := os.ReadFile(scriptPath)
	if err != nil {
		t.Fatalf("Failed to read certbot-entrypoint.sh: %v", err)
	}

	contentStr := string(content)

	// Validate staging flag variable
	if !strings.Contains(contentStr, "CERTBOT_STAGING") {
		t.Error("Should support CERTBOT_STAGING variable")
	}

	// Validate --staging flag usage
	if !strings.Contains(contentStr, "--staging") {
		t.Error("Should support --staging flag for testing")
	}
}

// TestCertbotEntrypointMount validates entrypoint is mounted correctly
func TestCertbotEntrypointMount(t *testing.T) {
	composePath := "docker-compose.prod.yml"

	content, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("Failed to read docker-compose.prod.yml: %v", err)
	}

	contentStr := string(content)

	// The certbot service: from its key to the next one of the same indent.
	_, certbotSection, found := strings.Cut(contentStr, "\n  certbot:\n")
	if !found {
		t.Fatal("no certbot service in docker-compose.prod.yml")
	}
	if next := regexp.MustCompile(`(?m)^ {0,2}[a-z]`).FindStringIndex(certbotSection); next != nil {
		certbotSection = certbotSection[:next[0]]
	}

	// Validate entrypoint script is mounted
	// The mount, not the entrypoint line, which names the same path.
	if !strings.Contains(certbotSection, ":/scripts/certbot-entrypoint.sh") {
		t.Error("Certbot entrypoint script should be mounted")
	}
}
