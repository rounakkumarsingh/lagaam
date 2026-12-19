package classify

//go:generate go run ../../tools/gen -models ../../tools/gen/models -out zz_generated_routes.go -pkg classify

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// restProtocols says which wire protocol each REST service speaks. A service listed here is
// ALWAYS classified by method, path, query and headers: its X-Amz-Target header and Action
// parameter are ignored, because the service ignores them too, and honouring them would let
// a request name a harmless operation while the path performs a destructive one.
var restProtocols = map[string]Protocol{
	"s3":     ProtocolRESTXML,
	"lambda": ProtocolRESTJSON,
}

// RESTProtocol returns the REST protocol of a service, or ProtocolUnknown if it is not one
// the router knows. The proxy uses it to pick an error shape before classification.
func RESTProtocol(service string) Protocol {
	return restProtocols[service]
}

// A candidate is a route compiled for matching.
type candidate struct {
	route
	segs []seg
	cons []string // constraint set: "q:key" (key present), "qv:key=value", "h:header"
}

type seg struct {
	label  string // label name for {Name} and {Name+}, "" for a literal
	text   string // the literal text
	greedy bool   // {Name+}: matches one or more remaining segments, must be last
}

// node is one step of the path trie. Literal segments beat label segments only in the
// specificity comparison below: the trie itself finds every route that could match.
type node struct {
	literal map[string]*node
	label   *node
	routes  []*candidate // routes ending exactly here
	greedy  []*candidate // routes whose greedy label starts here
}

type router struct{ root *node }

var routers = buildRouters()

func buildRouters() map[string]*router {
	out := make(map[string]*router, len(restRoutes))
	for svc, rs := range restRoutes {
		r := &router{root: &node{}}
		for _, rt := range rs {
			r.add(compile(rt))
		}
		out[svc] = r
	}
	return out
}

func compile(rt route) *candidate {
	c := &candidate{route: rt}
	trimmed := strings.TrimPrefix(rt.Path, "/")
	if trimmed != "" {
		for _, s := range strings.Split(trimmed, "/") {
			switch {
			case strings.HasPrefix(s, "{") && strings.HasSuffix(s, "+}"):
				c.segs = append(c.segs, seg{label: s[1 : len(s)-2], greedy: true})
			case strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}"):
				c.segs = append(c.segs, seg{label: s[1 : len(s)-1]})
			default:
				c.segs = append(c.segs, seg{text: s})
			}
		}
	}
	for _, q := range rt.Query {
		if k, _, hasValue := strings.Cut(q, "="); hasValue {
			c.cons = append(c.cons, "qv:"+q)
			c.cons = append(c.cons, "q:"+k)
		} else {
			c.cons = append(c.cons, "q:"+q)
		}
	}
	for _, q := range rt.ReqQuery {
		c.cons = append(c.cons, "q:"+q)
	}
	for _, h := range rt.ReqHeader {
		c.cons = append(c.cons, "h:"+h)
	}
	slices.Sort(c.cons)
	c.cons = slices.Compact(c.cons)
	return c
}

func (r *router) add(c *candidate) {
	n := r.root
	for _, s := range c.segs {
		switch {
		case s.greedy:
			n.greedy = append(n.greedy, c)
			return
		case s.label != "":
			if n.label == nil {
				n.label = &node{}
			}
			n = n.label
		default:
			if n.literal == nil {
				n.literal = map[string]*node{}
			}
			next := n.literal[s.text]
			if next == nil {
				next = &node{}
				n.literal[s.text] = next
			}
			n = next
		}
	}
	n.routes = append(n.routes, c)
}

// restResult is a successful REST classification.
type restResult struct {
	operation string
	resource  string
}

// classifyREST picks the one operation a REST request performs, or reports ok=false.
//
// It gathers every route whose method, path template, literal query keys and required
// query/header members the request satisfies, then keeps only the most specific: route A
// beats B when A demands at least everything B does (and more, or a more literal path).
// If exactly one route is left it wins; none, or several that cannot be ordered, is unknown
// and therefore "ask". It never picks among equals.
func classifyREST(service string, req *http.Request) (restResult, bool) {
	rt := routers[service]
	if rt == nil {
		return restResult{}, false
	}
	segs, ok := pathSegments(req.URL.EscapedPath())
	if !ok {
		return restResult{}, false
	}
	query := req.URL.Query()

	var matches []*candidate
	rt.root.collect(segs, &matches)

	var ok2 []*candidate
	for _, c := range matches {
		if c.Method == req.Method && satisfied(c, query, req.Header) {
			ok2 = append(ok2, c)
		}
	}
	var best []*candidate
	for i, a := range ok2 {
		dominated := false
		for j, b := range ok2 {
			if i != j && dominates(b, a) {
				dominated = true
				break
			}
		}
		if !dominated {
			best = append(best, a)
		}
	}
	if len(best) != 1 {
		return restResult{}, false
	}
	c := best[0]
	res := restResult{operation: c.Operation}
	for i, s := range c.segs {
		if c.Resource != "" && s.label == c.Resource {
			if s.greedy {
				res.resource = strings.Join(segs[i:], "/")
			} else {
				res.resource = segs[i]
			}
		}
	}
	return res, true
}

// pathSegments splits an escaped path into decoded segments. "/" has none, and "/bucket/"
// is read as "/bucket", as S3 does. ok is false for an undecodable path.
func pathSegments(escaped string) ([]string, bool) {
	trimmed := strings.TrimPrefix(escaped, "/")
	if trimmed == "" {
		return nil, true
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) == 2 && parts[1] == "" {
		parts = parts[:1]
	}
	for i, p := range parts {
		d, err := url.PathUnescape(p)
		if err != nil {
			return nil, false
		}
		parts[i] = d
	}
	return parts, true
}

// collect adds every route reachable from n that matches segs.
func (n *node) collect(segs []string, out *[]*candidate) {
	if len(segs) == 0 {
		*out = append(*out, n.routes...)
		return
	}
	if next := n.literal[segs[0]]; next != nil {
		next.collect(segs[1:], out)
	}
	if n.label != nil && segs[0] != "" {
		n.label.collect(segs[1:], out)
	}
	if strings.Join(segs, "/") != "" {
		*out = append(*out, n.greedy...)
	}
}

func satisfied(c *candidate, q url.Values, h http.Header) bool {
	for _, k := range c.cons {
		switch {
		case strings.HasPrefix(k, "q:"):
			if _, ok := q[k[2:]]; !ok {
				return false
			}
		case strings.HasPrefix(k, "qv:"):
			key, want, _ := strings.Cut(k[3:], "=")
			if !slices.Contains(q[key], want) {
				return false
			}
		case strings.HasPrefix(k, "h:"):
			if _, ok := h[http.CanonicalHeaderKey(k[2:])]; !ok {
				return false
			}
		}
	}
	return true
}

// dominates reports whether a is strictly more specific than b for the same request.
func dominates(a, b *candidate) bool {
	consSuper := subset(b.cons, a.cons)
	pathCmp := comparePaths(a.segs, b.segs) // 1: a more specific, 0: equal, -1: b more or incomparable
	if !consSuper || pathCmp < 0 {
		return false
	}
	return len(a.cons) > len(b.cons) || pathCmp > 0
}

func subset(small, big []string) bool {
	for _, s := range small {
		if !slices.Contains(big, s) {
			return false
		}
	}
	return true
}

// comparePaths returns 1 if a is more specific than b (never less specific at any position,
// and more specific somewhere), 0 if equally specific, and -1 otherwise.
func comparePaths(a, b []seg) int {
	n := min(len(a), len(b))
	result := 0
	for i := 0; i < n; i++ {
		ra, rb := segRank(a[i]), segRank(b[i])
		switch {
		case ra > rb:
			if result < 0 {
				return -1
			}
			result = 1
		case ra < rb:
			return -1
		}
	}
	// A greedy tail covers what the other spells out segment by segment.
	aGreedy := len(a) > 0 && a[len(a)-1].greedy
	bGreedy := len(b) > 0 && b[len(b)-1].greedy
	switch {
	case aGreedy && bGreedy:
		// Both end in a greedy label; the longer one spells out more of the path.
		switch {
		case len(a) < len(b):
			return -1
		case len(a) > len(b) && result == 0:
			result = 1
		}
	case !aGreedy && !bGreedy:
		if len(a) != len(b) {
			return -1
		}
	case bGreedy:
		if result == 0 {
			result = 1
		}
	default:
		return -1
	}
	return result
}

// segRank: a literal beats a plain label, which beats a greedy label.
func segRank(s seg) int {
	switch {
	case s.greedy:
		return 0
	case s.label != "":
		return 1
	default:
		return 2
	}
}

// HasRoute reports whether the generated router knows the operation of a REST service.
func HasRoute(service, operation string) bool {
	return slices.ContainsFunc(restRoutes[service], func(r route) bool { return r.Operation == operation })
}
