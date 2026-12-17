package main

import (
	"sort"
	"strings"
)

// envParams are the values `lagaam run` injects into the agent's environment.
type envParams struct {
	KeyID, Secret string
	Endpoint      string // http://127.0.0.1:<port>
	ConfigFile    string
	CredsFile     string
	Region        string
	SessionID     string
}

// scrubbed variables are removed from the agent's environment so nothing in it can reach AWS
// except through the proxy, or carry a credential of the user's.
var scrubbed = map[string]bool{
	"AWS_ACCESS_KEY_ID": true, "AWS_SECRET_ACCESS_KEY": true, "AWS_SESSION_TOKEN": true,
	"AWS_SECURITY_TOKEN": true, "AWS_ACCESS_KEY": true, "AWS_SECRET_KEY": true,
	"AWS_PROFILE": true, "AWS_DEFAULT_PROFILE": true,
	"AWS_CONFIG_FILE": true, "AWS_SHARED_CREDENTIALS_FILE": true, "AWS_SDK_LOAD_CONFIG": true,
	"AWS_REGION": true, "AWS_DEFAULT_REGION": true,
	"AWS_ENDPOINT_URL": true, "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": true,
	"AWS_EC2_METADATA_DISABLED":              true,
	"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI": true, "AWS_CONTAINER_CREDENTIALS_FULL_URI": true,
	"AWS_CONTAINER_AUTHORIZATION_TOKEN": true, "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": true,
	"AWS_WEB_IDENTITY_TOKEN_FILE": true, "AWS_ROLE_ARN": true, "AWS_ROLE_SESSION_NAME": true,
	"LAGAAM_SESSION": true,
}

// scrubbedPrefixes: AWS_ENDPOINT_URL_<SERVICE> overrides AWS_ENDPOINT_URL for that service, so
// any of them would send calls straight to AWS; AWS_BEARER_TOKEN_<SERVICE> are service API keys.
var scrubbedPrefixes = []string{"AWS_ENDPOINT_URL_", "AWS_BEARER_TOKEN_"}

// buildEnv returns the environment for the agent: the parent's environment minus everything
// credential- or endpoint-related, plus the placeholder session. It is pure so it can be
// tested without starting a process.
func buildEnv(parent []string, p envParams) []string {
	out := make([]string, 0, len(parent)+10)
	for _, kv := range parent {
		key, _, _ := strings.Cut(kv, "=")
		if scrubbed[key] || hasAnyPrefix(key, scrubbedPrefixes) {
			continue
		}
		out = append(out, kv)
	}
	set := map[string]string{
		"AWS_ACCESS_KEY_ID":           p.KeyID,
		"AWS_SECRET_ACCESS_KEY":       p.Secret,
		"AWS_ENDPOINT_URL":            p.Endpoint,
		"AWS_CONFIG_FILE":             p.ConfigFile,
		"AWS_SHARED_CREDENTIALS_FILE": p.CredsFile,
		"AWS_REGION":                  p.Region,
		"AWS_DEFAULT_REGION":          p.Region,
		"AWS_EC2_METADATA_DISABLED":   "true",
		"LAGAAM_SESSION":              p.SessionID,
	}
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+set[k])
	}
	return out
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}
