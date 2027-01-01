package main

import (
	"fmt"
	"os"
)

// blockUnsafeOutput is the final check after rendering. It never rewrites the
// output and never includes a secret value in its error message.
func (a analysis) blockUnsafeOutput(outputs ...string) bool {
	for _, out := range outputs {
		if a.secrets.ContainsCollectedSecret(out) {
			fmt.Fprintln(os.Stderr, "commitwit: refusing to emit or post output: secret detected")
			return true
		}
	}
	return false
}
