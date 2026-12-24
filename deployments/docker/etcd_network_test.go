package docker

import (
	"strings"
	"testing"
)

// etcd answers without a password, so nothing but APISIX shares a network with
// it. The production file is an overlay on docker-compose.yml and must not put
// it back.
func TestOnlyTheGatewayReachesEtcd(t *testing.T) {
	for _, file := range []string{"docker-compose.yml", "docker-compose.infra.yml"} {
		compose := readAppsFile(t, file)
		if etcd := composeServiceSection(t, compose, "etcd"); !strings.Contains(etcd, "- etcd-network") || strings.Contains(etcd, "- openidx-network") {
			t.Errorf("%s: etcd should be on etcd-network alone", file)
		}
		if gw := composeServiceSection(t, compose, "apisix"); !strings.Contains(gw, "- etcd-network") || !strings.Contains(gw, "- openidx-network") {
			t.Errorf("%s: apisix should be on both networks", file)
		}
		if n := strings.Count(compose, "- etcd-network"); n != 2 {
			t.Errorf("%s: %d services are on etcd-network, want 2", file, n)
		}
	}
	if strings.Contains(composeServiceSection(t, readAppsFile(t, "docker-compose.prod.yml"), "etcd"), "networks:") {
		t.Error("docker-compose.prod.yml should leave etcd's network to docker-compose.yml")
	}
}
