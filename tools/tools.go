//go:build tools

// Package tools pins build-time tool dependencies so versions stay reproducible.
// It is never imported by the binaries.
package tools

import (
	_ "github.com/a-h/templ"
	_ "github.com/c2sp/wycheproof"
)
