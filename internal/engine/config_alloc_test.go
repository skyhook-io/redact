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

func TestExampleAllocs(t *testing.T) {
	for _, input := range []string{
		`https:\/\/db\/shop`,
		`path=C:\work\logs request=ok\u0026status=200`,
		`password\\u003dhunter2`,
		"const apiKey = process.env.TOKEN;",
		"const token = await getToken();",
		"apiKey: process.env.STRIPE_KEY!,",
		"Authorization: Bearer {access-token}",
		"OPENAI_API_KEY=your_openai_api_key",
		"api_key = var.billing_key",
		`apiKey = "your_api_key";`,
		`{"api_key":"your_api_key"}`,
		`$api_key = $this->api_key;`,
		`$client = ['api_key' => $cfg['api_key']];`,
		"API_KEY=insert-your-api-key-here",
		"access_token=replace_with_your_access_token_here",
	} {
		if n := testing.AllocsPerRun(50, func() { Text(input) }); n != 0 {
			t.Errorf("%q: %g allocations", input, n)
		}
	}
}
