package main

import (
	"fmt"
	"os"
)

// blockUnsafeOutput is the final check after rendering. It never rewrites the
// output and never includes a secret value in its error message.
func (a analysis) blockUnsafeOutput(outputs ...string) bool {
	return a.blockUnsafeOutputKind("rendered", outputs...)
}

// blockUnsafeOutputKind checks outputs for collected secrets and prints the
// source category (never the secret value) when refusing.
func (a analysis) blockUnsafeOutputKind(kind string, outputs ...string) bool {
	for _, out := range outputs {
		if cat, ok := a.secrets.FindCollectedSecret(out); ok {
			fmt.Fprintf(os.Stderr, "commitwit: refusing to emit or post output: secret detected (%s matched in %s output)\n", cat, kind)
			return true
		}
	}
	return false
}
