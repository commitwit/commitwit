package check

import "strings"

func nestDQ(inner string, n int) string {
	s := inner
	for i := 0; i < n; i++ {
		s = "bash -c \"" + strings.ReplaceAll(strings.ReplaceAll(s, "\\", "\\\\"), "\"", "\\\"") + "\""
	}
	return s
}
