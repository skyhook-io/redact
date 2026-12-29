package engine

import (
	"slices"
	"strings"
	"testing"
)

func TestClassify(t *testing.T) {
	for want, names := range map[class]string{
		classDeviceCode: `device_code deviceCode device-code device.code`,
		classVerifier:   `code_verifier codeVerifier`,
		classStrong: `client_assertion clientAssertion password Password DB_PASSWORD dbPassword db-password config.db.password dbpassword passwd passphrase
			PASSWORD_2 password1 MYSQL_ROOT_PASSWORD DB_PASS DB_PWD client_secret clientSecret client-secret CLIENT_SECRET
			apiKey api_key API_KEY APIKey x-api-key X-Api-Key STRIPE_API_KEY apikey private_key privateKey secretKey
			SECRET_KEY_BASE BW_SESSION ingestion-key setup-key AWS_SECRET_ACCESS_KEY access_token accessToken auth_token refreshToken SLACK_TOKEN
			API_KEY_PROD MJ_APIKEY_PRIVATE webhookSecret passwords API_KEYS access_tokens sharedAccessKey AccountKey`,
		classPass:   `pass PWD pwd`,
		classCode:   `otp OTP otp_code totp mfa_code verificationCode verification_code one_time_code oneTimeCode sms_code reset_code 2FA_CODE 2fa_code`,
		classAbbrev: `client_sec appSec ACCESS_TOK refreshTok api_tok bearer-tok auth_tok`,
		classFernet: `FERNET_KEY fernetKey fernet-key`,
		classWeak:   `key auth bearer API_BEARER credentials creds keys REDIS_AUTH STRIPE_KEY GITHUB_PAT github-pat DUO_SKEY skey`,
		classSecret: `secret SECRET secrets cfg_secret_val db.secrets MY_SECRET`,
		classToken:  `token TOKEN tokens build_token`,
		classReference: `bearerName secretName secret_name tokenSecretRef passwordFile PASSWORD_FILE secretKeyRef.name token-file
			existingSecret tls.secret imagePullSecret imagePullSecrets passwordRef api_key_id AWS_ACCESS_KEY_ID privateKeyPath otp_version`,
		classNone: `MAX_TOKENS max_tokens prompt_tokens nextPageToken next-page-token continue_token cancellationToken
			tokenExpirationSeconds allowEmptyPassword hasPassword requirePassword passwordPolicy publicKey public_key publicToken MAPBOX_PUBLIC_TOKEN
			cacheKey partition_key sortKey s3.key foreign_key compass bypass monkey keyboard tokenizer author authority
			authorization bearerType replicas pat file-pattern DISPATCH automountServiceAccountToken passed keys_total secretsCount use_token
			status_code error_code country_code client_assertion_type code_challenge timeout_sec tok sec next_tok`,
	} {
		for _, n := range strings.Fields(names) {
			if got, _ := classify(n); got != want {
				t.Errorf("classify(%q) = %d, want %d", n, got, want)
			}
			if want.maybe() && !slices.ContainsFunc(slices.Concat(nameAnchors, codeAnchors, credentialAnchors), func(a string) bool { return strings.Contains(strings.ToLower(n), a) }) {
				t.Errorf("%q has no text anchor, so it is never looked at", n)
			}
		}
	}
	for n, want := range map[string]bool{"passwords": true, "API_KEYS": true, "tokens": true, "password": false, "pass": false, "DB_PASS": false} {
		if _, got := classify(n); got != want {
			t.Errorf("classify(%q) plural = %v, want %v", n, got, want)
		}
	}
}

// Every word that can end a weak or strong name must hold an anchor, or text
// with that name is never looked at.
func TestNameAnchors(t *testing.T) {
	heads := append([]string{"password", "passwd", "passphrase", "passcode", "pass", "pwd", "github_pat", "github-pat", "skey", "secret", "token", "key", "auth", "credential", "cred", "passwort", "passord", "seedphrase", "seed_phrase", "db_pw", "service-pw"}, compoundSecrets...)
	for _, h := range heads {
		ok := false
		for _, a := range nameAnchors {
			ok = ok || strings.Contains(h, a)
		}
		if !ok {
			t.Errorf("%q holds none of %q", h, nameAnchors)
		}
	}
}

func TestClassifyDoesNotAllocate(t *testing.T) {
	if n := testing.AllocsPerRun(100, func() { classify("config.prod.dbPasswordBase64"); classify("tokenExpirationSeconds") }); n != 0 {
		t.Errorf("%v allocations", n)
	}
}
