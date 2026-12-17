package policy

import "testing"

func TestGlobMatch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		pattern, name string
		want          bool
	}{
		{"*prod*", "prod", true},
		{"*prod*", "my-prod-table", true},
		{"*prod*", "PROD-Users", true},
		{"*prod*", "staging", false},
		{"prod*", "prod-users", true},
		{"prod*", "my-prod", false},
		{"*prod", "my-prod", true},
		{"*prod", "prod-x", false},
		{"prod", "prod", true},
		{"prod", "prod2", false},
		{"a*b*c", "axxbyyc", true},
		{"a*b*c", "axxcyyb", false},
		{"a*a", "a", false},
		{"a*a", "aa", true},
		{"*", "anything", true},
		{"*", "", true},
		{"", "", true},
		{"", "x", false},
		{"arn:aws:iam::*:role/prod-*", "arn:aws:iam::1:role/prod-deploy", true},
		{"a?c", "abc", false}, // ? is not a wildcard
	}
	for _, tt := range tests {
		t.Run(tt.pattern+"~"+tt.name, func(t *testing.T) {
			t.Parallel()
			if got := globMatch(tt.pattern, tt.name); got != tt.want {
				t.Errorf("globMatch(%q, %q) = %v, want %v", tt.pattern, tt.name, got, tt.want)
			}
		})
	}
}
