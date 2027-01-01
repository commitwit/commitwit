package card

import (
	"strings"
	"testing"
)

func TestHardCardSizeBoundary(t *testing.T) {
	for _, n := range []int{MaxCardBytes, MaxCardBytes + 1, HardMaxCardBytes} {
		if err := CheckSize(strings.Repeat("a", n)); err != nil {
			t.Errorf("%d bytes: unexpected error %v", n, err)
		}
	}
	for _, n := range []int{HardMaxCardBytes + 1, 65536, 86286} {
		called := false
		_, err := Post(1, "org/repo", strings.Repeat("a", n), func(stdin, name string, args ...string) ([]byte, error) {
			called = true
			return nil, nil
		})
		if err == nil || called {
			t.Errorf("%d bytes: err=%v, gh called=%v; want refusal before gh", n, err, called)
		}
	}
}
