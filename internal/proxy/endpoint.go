package proxy

import "regexp"

// Upstream is where a forwarded request goes and the region it must be re-signed for. The
// two differ from the agent's scope for global services: IAM lives in one place and only
// accepts signatures scoped to us-east-1, whatever region the agent is configured with.
type Upstream struct {
	Host   string
	Region string
}

// Resolver maps a credential scope's service and region to the upstream. ok is false when
// the proxy must not forward the request.
//
// The host is derived only from the signed credential scope, never from the Host header or
// the URL the agent sent, so an agent cannot aim the proxy (which holds real credentials) at
// an arbitrary server.
type Resolver func(service, region string) (up Upstream, ok bool)

// endpoint describes one forwarded service. global is empty for regional services, whose
// host is <service>.<region>.amazonaws.com.
type endpoint struct {
	global       string
	globalRegion string
}

// endpoints are the services DESIGN requires (must-have 2). A service that is not listed is
// refused: notably execute-api, so the agent cannot reach the approvals API through the proxy.
// S3 is addressed path-style, which is what every SDK does for a custom endpoint at an IP.
var endpoints = map[string]endpoint{
	"sts":            {},
	"dynamodb":       {},
	"s3":             {},
	"lambda":         {},
	"ec2":            {},
	"rds":            {},
	"cloudformation": {},
	"iam":            {global: "iam.amazonaws.com", globalRegion: "us-east-1"},
}

// regionRE matches commercial-partition region names such as us-east-1 or ap-south-1.
var regionRE = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)

// DefaultResolver resolves the services in endpoints for any commercial region.
func DefaultResolver(service, region string) (Upstream, bool) {
	e, ok := endpoints[service]
	if !ok || !regionRE.MatchString(region) {
		return Upstream{}, false
	}
	if e.global != "" {
		// The global endpoints above are the commercial partition's.
		if isOtherPartition(region) {
			return Upstream{}, false
		}
		return Upstream{Host: e.global, Region: e.globalRegion}, true
	}
	suffix := ".amazonaws.com"
	if isChina(region) {
		suffix += ".cn"
	}
	return Upstream{Host: service + "." + region + suffix, Region: region}, true
}

func isChina(region string) bool { return len(region) > 3 && region[:3] == "cn-" }

func isOtherPartition(region string) bool {
	return isChina(region) || (len(region) > 7 && region[:7] == "us-gov-")
}
