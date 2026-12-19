package engine

import "testing"

func TestStartsAt(t *testing.T) {
	// ^ stands right before the place asked about.
	for in, want := range map[string]bool{
		"^ghp_x": true, " ^ghp_x": true, "=^ghp_x": true, "-^ghp_x": true, "é^ghp_x": true,
		"a^ghp_x": false, "_^ghp_x": false, "9^ghp_x": false,
		`\n^npm_x`: true, `\^npm_x`: false, `\\^npm_x`: true, `\\n^pm_x`: false, `\^sk-x`: true,
		`\u0026^sk-x`: true, `\\u0026^sk-x`: false, `\u00^26sk-x`: false, `\x3d^sk-x`: true,
		"%3D^sk-x": true, "%^3Dsk-x": false, "3D^sk-x": false, "5%^sk-x": true,
		"\x1b[31m^sk-x": true, "\x1b[0;31m^sk-x": true, `\u001b[31m^sk-x`: true, `\u001b[0;1;31m^sk-x`: true,
		`\x1b[31m^sk-x`: true, `\033[31m^sk-x`: true,
		"[31m^sk-x": false, "a[31m^sk-x": false, "\x1b[31^sk-x": false,
		"averyveryveryverylongwordbefore^ghp_x": false,
	} {
		at := 0
		for in[at] != '^' {
			at++
		}
		if got := startsAt(in[:at]+in[at+1:], at); got != want {
			t.Errorf("startsAt(%q) = %v, want %v", in, got, want)
		}
	}
}
