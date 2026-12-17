// Package policies embeds the default Cedar policy pack so the binary carries it.
package policies

import _ "embed"

// Default is the text of default.cedar.
//
//go:embed default.cedar
var Default []byte
