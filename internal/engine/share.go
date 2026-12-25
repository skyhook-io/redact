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
	scheme := at - len("https://")
	if hasSuffixFold(line[:at], `https:\/\/`) {
		scheme = at - len(`https:\/\/`)
	} else if !hasSuffixFold(line[:at], "https://") {
		return out, at + 1
	}
	if !startsAt(line, scheme) {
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
		end, chars := i, 0
		for end < len(line) {
			c := line[end]
			if !isBase64URL(c) {
				if host != "share.1password.com" {
					break
				}
				// Also accept standard base64, including an escaped slash.
				if strings.HasPrefix(line[end:], `\/`) {
					end++
				} else if c != '+' && c != '/' {
					break
				}
			}
			end++
			chars++
		}
		if chars < minChars || isMask(line[i:end]) || isExampleID(line[i:end]) {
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
