package proxy

import "regexp"

// Resolver maps a credential scope's service and region to the upstream host. ok is false
// when the proxy must not forward the request.
//
// The host is derived only from the signed credential scope, never from the Host header or
// the URL the agent sent, so an agent cannot aim the proxy (which holds real credentials) at
// an arbitrary server.
type Resolver func(service, region string) (host string, ok bool)

// supportedServices are the services forwarded on Day 1.
var supportedServices = map[string]bool{"sts": true, "dynamodb": true}

// regionRE matches commercial-partition region names such as us-east-1 or ap-south-1.
var regionRE = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)

// DefaultResolver supports sts and dynamodb in any commercial region, using the regional
// endpoint (sts.<region>.amazonaws.com, dynamodb.<region>.amazonaws.com).
func DefaultResolver(service, region string) (string, bool) {
	if !supportedServices[service] || !regionRE.MatchString(region) {
		return "", false
	}
	return service + "." + region + ".amazonaws.com", true
}
