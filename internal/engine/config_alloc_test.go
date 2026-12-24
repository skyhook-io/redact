//go:build !race

package engine

import "testing"

// The race detector randomly discards sync.Pool entries, including the
// regexp package's cached execution state on a near miss. Measure steady
// state allocations in normal builds.
func TestCustomAllocs(t *testing.T) {
	r := customRules(t, benchConfig(10))
	if n := testing.AllocsPerRun(100, func() { r.Text("hello acme1_! X-InTeRnAl-2-AuTh-header") }); n != 0 {
		t.Errorf("clean text: %g allocations", n)
	}
}
