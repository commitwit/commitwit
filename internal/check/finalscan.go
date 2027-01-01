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
	_, ok := sr.FindCollectedSecret(s)
	return ok
}

// FindCollectedSecret reports whether s contains any collected secret value of
// at least finalScanMinLen bytes, and returns the source category (never the
// secret value itself).
func (sr SecretReport) FindCollectedSecret(s string) (string, bool) {
	if len(sr.collected) == 0 && len(sr.values) == 0 {
		return "", false
	}
	findIn := func(text string) (string, bool) {
		for _, c := range sr.collected {
			if len(c.value) >= finalScanMinLen && strings.Contains(text, c.value) {
				if c.category != "" {
					return c.category, true
				}
				return "collected secret", true
			}
		}
		for _, v := range sr.values {
			if len(v) >= finalScanMinLen && strings.Contains(text, v) {
				return "collected secret", true
			}
		}
		return "", false
	}
	if cat, ok := findIn(s); ok {
		return cat, true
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
				return "unparseable JSON output", true
			}
			if str, ok := tok.(string); ok {
				if cat, hit := findIn(str); hit {
					return cat, true
				}
			}
		}
	}
	return "", false
}
