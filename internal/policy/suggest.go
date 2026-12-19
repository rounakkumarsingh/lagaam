package policy

import (
	"bytes"
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/cedar-policy/cedar-go/types"
)

// Observed is one call that a session actually made.
type Observed struct {
	Action   string // "service:Operation"
	Resource string // empty when the call names none, or none could be determined
}

// Suggest turns observed calls into Cedar permit rules, one per action, scoped to exactly the
// resources seen. It never writes a permit for a Destroy or Privilege action, a protected
// resource, an operation in no group, or a write whose resource is unknown: those are listed
// in comments. Everything taken from the log is quoted, because the agent chose it.
func Suggest(calls []Observed, protected []string) []byte {
	sorted := slices.Clone(calls)
	slices.SortFunc(sorted, func(a, b Observed) int {
		return cmp.Or(strings.Compare(a.Action, b.Action), strings.Compare(a.Resource, b.Resource))
	})
	sorted = slices.Compact(sorted)

	var actions []string
	resources := map[string][]string{}
	var left []string
	for _, c := range sorted {
		why := leftOut(c, protected)
		if why != "" {
			left = append(left, fmt.Sprintf("//   %s on %s: %s\n", strconv.QuoteToASCII(c.Action), strconv.QuoteToASCII(c.Resource), why))
			continue
		}
		if _, seen := resources[c.Action]; !seen {
			actions = append(actions, c.Action)
		}
		resources[c.Action] = append(resources[c.Action], c.Resource)
	}

	var b bytes.Buffer
	for _, action := range actions {
		names := make([]string, len(resources[action]))
		for i, r := range resources[action] {
			names[i] = cedarString(r)
		}
		condition := "resource.name == " + names[0]
		if len(names) > 1 {
			condition = "[" + strings.Join(names, ", ") + "].contains(resource.name)"
		}
		fmt.Fprintf(&b, "\npermit (principal, action == Action::%s, resource)\nwhen { %s };\n", cedarString(action), condition)
	}
	if len(actions) == 0 {
		b.WriteString("\n// Nothing observed qualifies for a permit.\n")
	}
	if len(left) > 0 {
		b.WriteString("\n// Left as ask/deny on purpose:\n")
		b.WriteString(strings.Join(left, ""))
	}
	return b.Bytes()
}

// leftOut says why a call gets no permit, or "" if it gets one.
func leftOut(c Observed, protected []string) string {
	service, operation, _ := strings.Cut(c.Action, ":")
	group := Group(service, operation)
	switch {
	case group == GroupDestroy:
		return "it deletes things"
	case group == GroupPrivilege:
		return "it changes identities or permissions"
	case group == "":
		return "the operation is in no group"
	case service == "execute-api":
		return "it can reach the approvals API"
	case c.Resource != "" && matchesAny(protected, c.Resource):
		return "the resource is protected"
	case c.Resource == "" && group != GroupRead:
		return "the resource is unknown"
	}
	return ""
}

func cedarString(s string) string { return string(types.String(s).MarshalCedar()) }
