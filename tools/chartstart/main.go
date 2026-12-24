// Command chartstart reads a rendered Helm chart and asks, for every service
// in it, the question the service asks itself at start: does this environment
// pass the production check (config.ValidateProduction)? A chart can render,
// lint and install, and still ship services that exit on their first line.
//
//	helm template openidx deployments/kubernetes/helm/openidx ... | go run ./tools/chartstart
//
// It exits 1 when a service would refuse to start, or when no service was found.
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/openidx/openidx/internal/common/config"
)

// services maps a Deployment's component label to the name the binary loads
// its configuration under. verify-service is absent: it reads neither the
// shared configuration nor this check.
var services = map[string]string{
	"identity-service":     "identity-service",
	"governance-service":   "governance-service",
	"provisioning-service": "provisioning-service",
	"audit-service":        "audit-service",
	"admin-api":            "admin-api",
	"gateway-service":      "gateway-service",
	"oauth-service":        "oauth-service",
	"access-service":       "access-service",
	"event-relay":          "event-relay",
}

// What a value from outside the render stands for: an external secret store
// holds it, so only its shape matters here.
var outside = map[string]string{
	"DATABASE_URL":        "postgres://openidx_app:x@db.example:5432/openidx?sslmode=require",
	"DATABASE_BYPASS_URL": "postgres://openidx_bypass:x@db.example:5432/openidx?sslmode=require",
	"REDIS_URL":           "rediss://:x@redis.example:6379",
	"ENCRYPTION_KEY":      standIn("encryption-key")[:32],
	"VAULT_KEK":           base64.StdEncoding.EncodeToString([]byte(standIn("vault-kek")[:32])),
}

var outsideSecret = standIn("secret")

// standIn makes a value with a real secret's length and mix of characters, so
// that none has to be written in this file, where a secret scan would find it.
func standIn(name string) string {
	sum := sha256.Sum256([]byte("chartstart " + name))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type ref struct {
	Name string `yaml:"name"`
	Key  string `yaml:"key"`
}

type object struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name   string            `yaml:"name"`
		Labels map[string]string `yaml:"labels"`
	} `yaml:"metadata"`
	Data       map[string]string `yaml:"data"`
	StringData map[string]string `yaml:"stringData"`
	Spec       struct {
		Target struct {
			Name string `yaml:"name"`
		} `yaml:"target"`
		Data []struct {
			SecretKey string `yaml:"secretKey"`
		} `yaml:"data"`
		Template struct {
			Metadata struct {
				Labels map[string]string `yaml:"labels"`
			} `yaml:"metadata"`
			Spec struct {
				Containers []container `yaml:"containers"`
			} `yaml:"spec"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

type container struct {
	Name    string `yaml:"name"`
	EnvFrom []struct {
		ConfigMapRef *ref `yaml:"configMapRef"`
		SecretRef    *ref `yaml:"secretRef"`
	} `yaml:"envFrom"`
	Env []struct {
		Name      string `yaml:"name"`
		Value     string `yaml:"value"`
		ValueFrom *struct {
			SecretKeyRef    *ref `yaml:"secretKeyRef"`
			ConfigMapKeyRef *ref `yaml:"configMapKeyRef"`
		} `yaml:"valueFrom"`
	} `yaml:"env"`
}

type sources struct{ configMaps, secrets map[string]map[string]string }

func fromOutside(key string) string {
	if v, ok := outside[key]; ok {
		return v
	}
	return outsideSecret
}

// environments returns what each service's container would see, by component.
func environments(r io.Reader) (map[string]map[string]string, error) {
	src := sources{map[string]map[string]string{}, map[string]map[string]string{}}
	pods := map[string]container{}
	dec := yaml.NewDecoder(r)
	for {
		var node yaml.Node
		if err := dec.Decode(&node); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("read the render: %w", err)
		}
		var kind struct {
			Kind string `yaml:"kind"`
		}
		if err := node.Decode(&kind); err != nil {
			return nil, err
		}
		switch kind.Kind {
		case "ConfigMap", "Secret", "ExternalSecret", "Deployment":
		default:
			continue
		}
		var o object
		if err := node.Decode(&o); err != nil {
			return nil, fmt.Errorf("%s: %w", kind.Kind, err)
		}
		if err := src.add(o); err != nil {
			return nil, err
		}
		component := o.Spec.Template.Metadata.Labels["app.kubernetes.io/component"]
		if _, ok := services[component]; ok && o.Kind == "Deployment" && len(o.Spec.Template.Spec.Containers) > 0 {
			pods[component] = o.Spec.Template.Spec.Containers[0]
		}
	}
	out := map[string]map[string]string{}
	for component, c := range pods {
		out[component] = src.environment(c)
	}
	return out, nil
}

func (s sources) add(o object) error {
	switch o.Kind {
	case "ConfigMap":
		s.configMaps[o.Metadata.Name] = o.Data
	case "Secret":
		values := map[string]string{}
		for k, v := range o.Data {
			raw, err := base64.StdEncoding.DecodeString(v)
			if err != nil {
				return fmt.Errorf("secret %s, key %s: %w", o.Metadata.Name, k, err)
			}
			values[k] = string(raw)
		}
		for k, v := range o.StringData {
			values[k] = v
		}
		s.secrets[o.Metadata.Name] = values
	case "ExternalSecret":
		values := map[string]string{}
		for _, d := range o.Spec.Data {
			values[d.SecretKey] = fromOutside(d.SecretKey)
		}
		s.secrets[o.Spec.Target.Name] = values
	}
	return nil
}

// environment applies Kubernetes' order: envFrom in turn, the later winning,
// then env over all of them.
func (s sources) environment(c container) map[string]string {
	env := map[string]string{}
	for _, f := range c.EnvFrom {
		if f.ConfigMapRef != nil {
			for k, v := range s.configMaps[f.ConfigMapRef.Name] {
				env[k] = v
			}
		}
		if f.SecretRef != nil {
			for k, v := range s.secrets[f.SecretRef.Name] {
				env[k] = v
			}
		}
	}
	for _, e := range c.Env {
		switch {
		case e.ValueFrom == nil:
			env[e.Name] = e.Value
		case e.ValueFrom.SecretKeyRef != nil:
			if v, ok := s.secrets[e.ValueFrom.SecretKeyRef.Name][e.ValueFrom.SecretKeyRef.Key]; ok {
				env[e.Name] = v
			} else {
				env[e.Name] = fromOutside(e.Name)
			}
		case e.ValueFrom.ConfigMapKeyRef != nil:
			env[e.Name] = s.configMaps[e.ValueFrom.ConfigMapKeyRef.Name][e.ValueFrom.ConfigMapKeyRef.Key]
		}
	}
	return env
}

// check loads the service's configuration from env, as the binary does, and
// runs the start check.
func check(service string, env map[string]string) error {
	os.Clearenv()
	for k, v := range env {
		if err := os.Setenv(k, v); err != nil {
			return err
		}
	}
	cfg, err := config.Load(service)
	if err != nil {
		return err
	}
	if !cfg.IsProduction() {
		return fmt.Errorf("APP_ENV is %q, so the production check does not apply", env["APP_ENV"])
	}
	return cfg.ValidateProduction()
}

func run(in io.Reader, out io.Writer) (failed int, err error) {
	envs, err := environments(in)
	if err != nil {
		return 0, err
	}
	if len(envs) == 0 {
		return 0, errors.New("no OpenIDX service in the render")
	}
	names := make([]string, 0, len(envs))
	for n := range envs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := check(services[n], envs[n]); err != nil {
			failed++
			fmt.Fprintf(out, "FAIL %s would not start:\n  %s\n", n, strings.ReplaceAll(err.Error(), "\n", "\n  "))
			continue
		}
		fmt.Fprintf(out, "ok   %s\n", n)
	}
	return failed, nil
}

func main() {
	failed, err := run(os.Stdin, os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "chartstart:", err)
		os.Exit(1)
	}
	if failed > 0 {
		os.Exit(1)
	}
}
