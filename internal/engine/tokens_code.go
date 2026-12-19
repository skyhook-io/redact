package engine

import "strings"

// Code hosting, packages, builds and monitoring.
var codeTokens = []*token{
	// https://apidocs.aikido.dev/reference/authorization
	{id: "aikido-token", pattern: `AIK_(?:SECRET_[A-Za-z0-9]{64,}|CI_[A-Za-z0-9]{20,})`},
	// https://airtable.com/developers/web/api/authentication
	{id: "airtable-token", pattern: `pat[A-Za-z0-9]{14}\.[0-9a-fA-F]{64}`},
	// https://jfrog.com/help/r/jfrog-platform-administration-documentation/api-keys
	{id: "artifactory-token", pattern: `AKCp[A-Za-z0-9]{68,}|cmVmdGtu[A-Za-z0-9]{56,}`},
	// https://support.atlassian.com/atlassian-account/docs/manage-api-tokens-for-your-atlassian-account/
	{id: "atlassian-token", pattern: `ATATT3xFfG[A-Za-z0-9+/=_-]{40,}`},
	// https://axiom.co/docs/reference/tokens
	{id: "axiom-token", pattern: `xa[ap]t-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`},
	// https://support.atlassian.com/bitbucket-cloud/docs/api-tokens/
	{id: "bitbucket-token", pattern: `(?:ATBB[A-Za-z0-9_=.-]{20,200}|ATCTT3xFfG[A-Za-z0-9+/=_-]{40,}|BBDC-[A-Za-z0-9+/=_-]{32,})`},
	// https://buildkite.com/docs/apis/managing-api-tokens
	{id: "buildkite-token", pattern: `bk(?:ua|aa|aj|ar|ct|pt|pat|ps|jat|tx)_[A-Za-z0-9_-]{40,}`},
	// https://circleci.com/docs/managing-api-tokens/
	{id: "circleci-token", pattern: `CCI(?:PAT|PRJ)_[A-Za-z0-9_-]{1,64}_[A-Za-z0-9_-]{32,}`},
	// https://github.com/clojars/clojars-web/wiki/Deploying#deploy-tokens
	{id: "clojars-token", pattern: `CLOJARS_[A-Za-z0-9]{60,}`},
	// https://help.cloudsmith.io/docs/api-key
	{id: "cloudsmith-token", pattern: `csa_[A-Za-z0-9]{36,}`},
	// https://configcat.com/docs/sdk-reference/overview/
	{id: "configcat-sdk-key", pattern: `configcat-sdk-1/[A-Za-z0-9_-]{22}/[A-Za-z0-9_-]{22}`},
	// https://doc.rust-lang.org/cargo/reference/registry-authentication.html
	{id: "crates-io-token", pattern: `cio(?:_tp_)?[A-Za-z0-9]{32}`, common: true},
	// https://docs.devcycle.com/sdk/features/
	{id: "devcycle-key", pattern: `dvc_server_[A-Za-z0-9_-]{16,}`},
	// https://docs.devin.ai/api-reference/overview
	{id: "devin-token", pattern: `(?:apk_(?:user_)?[A-Za-z0-9+/=_-]{80,}|cog_[A-Za-z2-7]{52,})`, common: true},
	// https://docs.dynatrace.com/docs/dynatrace-api/basics/dynatrace-api-authentication
	{id: "dynatrace-token", pattern: `dt0[a-zA-Z][0-9]{2}\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{64}`},
	// https://docs.endorlabs.com/rest-api/using-the-rest-api/
	{id: "endorlabs-token", pattern: `endr\+[A-Za-z0-9_-]{16,}`},
	// https://www.figma.com/developers/api#access-tokens
	{id: "figma-token", pattern: `fig[do]_[A-Za-z0-9_-]{22,}`},
	// https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github
	{id: "github-fine-grained-token", pattern: `github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59,}`},
	// https://github.blog/engineering/platform-security/behind-githubs-new-authentication-token-formats/
	{id: "github-token", pattern: `gh[pousr]_[A-Za-z0-9]{36,}`},
	// https://docs.gitlab.com/administration/incoming_email/
	{id: "gitlab-incoming-email-token", pattern: `incoming\+[A-Za-z0-9._-]{1,200}-[0-9]+-(?:glimt-)?[a-z0-9]{20,32}-(?:issue|merge-request)(?:-[0-9]+)?`},
	// https://docs.gitlab.com/security/tokens/#token-prefixes
	{id: "gitlab-token", pattern: `(?:gl(?:pat|ptt|dt|rt|rtr|cbt|ft|soat|imt|agent|oas|ffct|wt)-|GR1348941)[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9]{2}\.?[A-Za-z0-9]{7,16})?`},
	// https://grafana.com/docs/grafana/latest/administration/service-accounts/
	{id: "grafana-token", pattern: `(?:glsa_[A-Za-z0-9]{32,}_[0-9a-fA-F]{8}|glc_[A-Za-z0-9+/=_-]{32,}|eyJrIjoi[A-Za-z0-9+/=_-]{60,120})`},
	// https://developer.harness.io/docs/platform/automation/api/add-and-manage-api-keys/
	{id: "harness-api-key", pattern: `(?:pat|sat)\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{20,}`},
	// https://docs.honeycomb.io/get-started/configure/environments/manage-api-keys/
	{id: "honeycomb-api-key", pattern: `hc[a-z](?:(?:i[kc]|lk)_[A-Za-z0-9]{58,}|mk_[A-Za-z0-9]{26}:?[A-Za-z0-9]{32,})`, anchor: `(?:ik|ic|lk|mk)_`, before: 3},
	// https://api.intra.42.fr/apidoc/guides/getting_started
	{id: "intra42-client-secret", pattern: `s-s4t2(?:ud|af)-[0-9a-f]{64}`},
	// https://docs.launchdarkly.com/home/account-security/api-access-tokens
	{id: "launchdarkly-key", pattern: `sdk-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`, common: true},
	// https://linear.app/developers/graphql#personal-api-keys
	{id: "linear-token", pattern: `lin_(?:api|oauth)_[A-Za-z0-9]{40,}`},
	// https://docs.mergify.com/api/
	{id: "mergify-key", pattern: `mergify_application_key_[A-Za-z0-9_-]{40,}`},
	// https://docs.newrelic.com/docs/apis/intro-apis/new-relic-api-keys/
	{id: "newrelic-key", pattern: `(?:NRAK-[A-Z0-9]{27,}|NRAA-[0-9a-fA-F]{27,}|NRII-[A-Za-z0-9_-]{32,})`},
	// https://developers.notion.com/docs/authorization
	{id: "notion-token", pattern: `ntn_[A-Za-z0-9]{46,}`},
	{id: "notion-legacy-token", pattern: `secret_[A-Za-z0-9]{43}`, common: true},
	// https://github.blog/security/announcing-npms-new-access-token-format/
	{id: "npm-token", pattern: `npm_[A-Za-z0-9]{36}`},
	// https://learn.microsoft.com/en-us/nuget/nuget-org/publish-a-package#create-api-keys
	{id: "nuget-api-key", pattern: `oy2[a-z0-9]{43}`, common: true},
	// https://octopus.com/docs/octopus-rest-api/how-to-create-an-api-key
	{id: "octopus-deploy-key", pattern: `API-[A-Z0-9]{26,31}`, ending: true},
	// https://learning.postman.com/docs/developer/postman-api/authentication/
	{id: "postman-api-key", pattern: `PMAK-[A-Za-z0-9]{24}-[A-Za-z0-9]{34}`},
	// https://docs.prefect.io/v3/manage/cloud/manage-users/api-keys
	{id: "prefect-api-key", pattern: `pn[ub]_[A-Za-z0-9]{36,}`},
	// https://pypi.org/help/#apitoken
	{id: "pypi-token", pattern: `pypi-AgE[A-Za-z0-9_-]{50,}`},
	// https://docs.readme.com/main/reference/authentication
	{id: "readme-api-key", pattern: `rdme_[A-Za-z0-9]{70,}`},
	// https://docs.rootly.com/api-reference/overview
	{id: "rootly-api-key", pattern: `rootly_[0-9a-fA-F]{64,}`},
	// https://guides.rubygems.org/api-key-scopes/
	{id: "rubygems-api-key", pattern: `rubygems_[0-9a-fA-F]{48,}`},
	// https://docs.sentry.io/api/auth/
	{id: "sentry-token", pattern: `(?:sntrys_[A-Za-z0-9+/=_-]{40,}|sntry[uai]_[0-9a-fA-F]{64})`},
	// https://console.settlemint.com/documentation/building-with-settlemint/dev-tools/application-access-tokens
	{id: "settlemint-token", pattern: `sm_(?:pat|aat|sat)_[A-Za-z0-9]{16,}`},
	// https://docs.snyk.io/snyk-api/authentication-for-api
	{id: "snyk-token", pattern: `snyk_(?:uat|sat|pat)\.[A-Za-z0-9_-]{6,64}(?:\.[A-Za-z0-9_-]{6,})+`},
	// https://docs.sonarsource.com/sonarqube-server/latest/user-guide/managing-tokens/
	{id: "sonar-token", pattern: `sq[upab]_[A-Za-z0-9]{40,}`},
	// https://sourcegraph.com/docs/cli/how-tos/creating_an_access_token
	{id: "sourcegraph-token", pattern: `(?:sgp_(?:(?:[0-9a-fA-F]{16}|local)_)?[0-9a-fA-F]{40}|slk_[0-9a-fA-F]{64})`},
	// https://docs.trufflesecurity.com/
	{id: "trufflehog-key", pattern: `thog-(?:key-[0-9a-fA-F]{16,}|secret-[0-9a-fA-F]{32,})`},
	// https://docs.tuist.dev/
	{id: "tuist-token", pattern: `tuist_[0-9A-Za-z]{8}-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}-[0-9A-Za-z]{12}_[A-Za-z0-9+/=]{8,}`},
	// https://www.unkey.com/docs/security/root-keys
	{id: "unkey-key", pattern: `unkey_[A-Za-z0-9]{20,}`},
	// https://wakatime.com/developers
	{id: "wakatime-key", pattern: `waka_[A-Za-z0-9-]{36,}`},
}

// githubAppTokenDetector matches the newer GitHub App token form
// ghs_<app id>_<JWT>, or without the id.
func githubAppTokenDetector() detector {
	return detector{
		id:      "github-app-token",
		anchors: []string{"ghs_", "ghu_"},
		match:   matchGitHubAppToken,
	}
}

func matchGitHubAppToken(line string, from, at int, out []Finding) ([]Finding, int) {
	if !startsAt(line, at) {
		return out, at + 1
	}
	j := at + len("ghs_")
	for j < len(line) && isDigit(line[j]) {
		j++
	}
	if j > at+len("ghs_") && j < len(line) && line[j] == '_' {
		j++
	}
	// Resume at j (not j+1) when no JWT starts here so a nested ghs_ at j is not skipped.
	if !strings.HasPrefix(line[j:], "eyJ") {
		return out, j
	}
	end, ok := jwtEnd(line, j)
	if !ok {
		for j < len(line) && isBase64URL(line[j]) { // as in matchJWT
			j++
		}
		return out, j
	}
	return append(out, Finding{Start: at, End: end}), end
}
