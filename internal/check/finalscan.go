package check

import (
	"encoding/json"
	"io"
	"strings"
)

// finalScanMinLen is the minimum length, in bytes, of a collected secret value
// that the final fail-closed output scan looks for. Shorter values (Scrub still
// removes collected values of 4 bytes or more from individual fields) are exempt
// from the final scan because common short values such as "pass" also occur in
// fixed template text and enum values.
const finalScanMinLen = 8

// ContainsCollectedSecret reports whether s contains any collected secret value
// of at least finalScanMinLen bytes. In addition to the raw bytes, JSON output is
// decoded so that escaped characters cannot hide a value.
func (sr SecretReport) ContainsCollectedSecret(s string) bool {
	if len(sr.values) == 0 {
		return false
	}
	contains := func(text string) bool {
		for _, v := range sr.values {
			if len(v) >= finalScanMinLen && strings.Contains(text, v) {
				return true
			}
		}
		return false
	}
	if contains(s) {
		return true
	}
	if json.Valid([]byte(s)) {
		dec := json.NewDecoder(strings.NewReader(s))
		dec.UseNumber()
		for {
			tok, err := dec.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				return true
			}
			if str, ok := tok.(string); ok && contains(str) {
				return true
			}
		}
	}
	return false
}
