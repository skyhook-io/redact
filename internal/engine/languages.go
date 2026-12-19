package engine

import (
	"slices"
	"strings"
)

// foreignPasswords is the word for password in other languages, in lower case.
// Those with the English word in them, such as Passwort, are in classify.
var foreignPasswords = []string{
	"contraseña", "contrasena", "senha", "palavra-passe", // Spanish, Portuguese
	"mot de passe", "mot_de_passe", "parola", "parolă", "kennwort", // French, Italian, Turkish, Romanian, German
	"wachtwoord", "lösenord", "adgangskode", "salasana", // Dutch, Swedish, Danish, Finnish
	"hasło", "heslo", "jelszó", "lozinka", // Polish, Czech, Slovak, Hungarian, Croatian
	"пароль", "парола", "лозинка", "κωδικός", "κωδικός πρόσβασης", // Russian, Ukrainian, Bulgarian, Serbian, Greek
	"şifre", "şifrə", "kata sandi", "mật khẩu", // Turkish, Azerbaijani, Indonesian, Vietnamese
	"密码", "密碼", "口令", "パスワード", "비밀번호", "รหัสผ่าน", "पासवर्ड", // Chinese, Japanese, Korean, Thai, Hindi
	"كلمة المرور", "كلمة السر", "رمز عبور", "گذرواژه", "סיסמה", "סיסמא", // Arabic, Urdu, Persian, Hebrew
}

// foreignKeys are words for a key or a token, whose value must look generated.
var foreignKeys = []string{"密钥", "密鑰", "令牌", "秘密鍵", "トークン", "토큰", "токен", "ключ доступа", "ключ доступу", "clé secrète", "clave secreta", "chave secreta", "parola chiave", "cheie secretă"}

// foreignNames are all those words as they are written: şifre, Şifre and ŞİFRE.
var foreignNames = func() []string {
	var all []string
	for _, w := range slices.Concat(foreignPasswords, foreignKeys) {
		upper := strings.ToUpper(w)
		first := len(string([]rune(w)[:1]))
		all = append(all, w, strings.ToUpper(w[:first])+w[first:], upper)
		if strings.HasPrefix(w, "ş") {
			all = append(all, strings.ReplaceAll(upper, "I", "İ"))
		}
	}
	slices.Sort(all)
	return slices.Compact(all)
}()

// isForeignPassword reports whether name ends in one of foreignNames.
func isForeignPassword(name string) bool {
	return slices.ContainsFunc(foreignNames, func(w string) bool { return strings.HasSuffix(name, w) && startsForeign(name, len(name)-len(w)) })
}

// isForeignKey is isForeignPassword for foreignKeys.
func isForeignKey(name string) bool {
	name = strings.ToLower(name)
	return slices.ContainsFunc(foreignKeys, func(w string) bool { return strings.HasSuffix(name, w) })
}

// startsForeign reports whether a word starts at line[at:]. Chinese and others
// have no space before it.
func startsForeign(line string, at int) bool {
	return at == 0 || line[at] >= 0x80 || !isAlnum(line[at-1]) && line[at-1] < 0x80
}

// matchForeignName is matchNamedValue for foreignNames.
func matchForeignName(line string, from, at int, out []Finding) ([]Finding, int) {
	n := name{start: at, class: classStrong}
	for _, w := range foreignNames {
		if len(w) > n.end-at && strings.HasPrefix(line[at:], w) {
			n.end = at + len(w)
		}
	}
	if !startsForeign(line, at) {
		return out, n.end
	}
	for n.start > from && (isNameByte(line[n.start-1]) || line[n.start-1] >= 0x80) {
		n.start-- // the quote is before the whole name
	}
	n.readQuote(line)
	f, val := n.separator(line)
	if val >= len(line) || f == formNone {
		return out, n.end
	}
	if slices.Contains(foreignKeys, strings.ToLower(line[at:n.end])) {
		n.class, n.weak = classToken, true
	}
	if f == formSpace {
		n.unsure = true
	} else if f == formColon { // "wachtwoord: verlopen" is a message
		outer, _ := n.outer()
		v := restOfLine(line, val)
		n.unsure = !startsLine(line, outer) || strings.Contains(v, " ") || !strings.ContainsAny(v, "0123456789")
	}
	return hideValue(line, val, f, n, out, n.end)
}
