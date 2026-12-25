package engine

import "strings"

var shareHosts = []string{
	"share.1password.com", "pass.proton.me",
	"send.bitwarden.com", "send.bitwarden.eu",
	"vault.bitwarden.com", "vault.bitwarden.eu",
}

// Hide the decryption key in a share link while keeping the item ID.
// https://agilebits.github.io/security-design/share.html
// https://proton.me/support/pass-secure-link-security
// https://bitwarden.com/blog/bitwarden-send-how-it-works/
func matchShareLink(line string, _, at int, out []Finding) ([]Finding, int) {
	// Each slash may be escaped independently in nested JSON. A link
	// can start right after an escaped newline or Markdown underscore.
	before := line[:at]
	for range 2 {
		if !strings.HasSuffix(before, "/") {
			return out, at + 1
		}
		before = strings.TrimRight(before[:len(before)-1], "\\")
	}
	if !hasSuffixFold(before, "https:") {
		return out, at + 1
	}
	for _, host := range shareHosts {
		if !hasPrefixFold(line[at:], host) {
			continue
		}
		i := at + len(host)
		minChars := 22 // 16 bytes in unpadded base64url
		switch host {
		case "share.1password.com":
			i = afterURLPath(line, i, "/s#")
			minChars = 43 // 32 bytes
		case "pass.proton.me":
			i = afterShareID(line, i, "/s/", "#")
		case "vault.bitwarden.com", "vault.bitwarden.eu":
			i = afterShareID(line, i, "/#/send/", "/")
		default: // send.bitwarden.com and send.bitwarden.eu
			i = afterShareID(line, i, "/#", "/")
		}
		if i < 0 {
			break
		}
		// 1Password also uses standard base64, including escaped slashes.
		standard := host == "share.1password.com"
		end, chars := i, 0
		for end < len(line) {
			if isBase64URL(line[end]) || standard && line[end] == '+' {
				end++
			} else if standard {
				slash := afterURLPath(line, end, "/")
				if slash < 0 {
					break
				}
				end = slash
			} else {
				break
			}
			chars++
		}
		if chars < minChars || isMask(line[i:end]) || chars <= maxHarmlessLen && isExampleID(line[i:end]) {
			break
		}
		for end < len(line) && line[end] == '=' {
			end++
		}
		return append(out, Finding{Start: i, End: end}), end
	}
	return out, at + 1
}

// afterShareID skips the public ID between two fixed parts of a share link.
func afterShareID(line string, i int, prefix, sep string) int {
	start := afterURLPath(line, i, prefix)
	if start < 0 {
		return -1
	}
	end := start
	for end < len(line) && isBase64URL(line[end]) {
		end++
	}
	if end == start {
		return -1
	}
	return afterURLPath(line, end, sep)
}
