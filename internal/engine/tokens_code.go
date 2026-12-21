package engine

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
	// https://learn.microsoft.com/en-us/azure/devops/organizations/accounts/use-personal-access-tokens-to-authenticate?view=azure-devops
	{id: "azure-devops-token", pattern: `[A-Za-z0-9]{76}AZDO[A-Za-z0-9]{4}`, anchor: `AZDO`, before: 76, common: true},
	// https://support.atlassian.com/bitbucket-cloud/docs/api-tokens/
	{id: "bitbucket-token", pattern: `(?:ATBB[A-Za-z0-9_=.-]{20,200}|ATCTT3xFfG[A-Za-z0-9+/=_-]{40,}|BBDC-[A-Za-z0-9+/=_-]{32,})`},
	// https://raw.githubusercontent.com/bitrise-io/bitrise/master/internal/auth/auth.go
	{id: "bitrise-token", pattern: `bit[pw]at_[A-Za-z0-9_-]{20,}`, common: true},
	// https://buildkite.com/docs/apis/managing-api-tokens
	{id: "buildkite-token", pattern: `bk(?:ua|aa|aj|ar|ct|pt|pat|ps|jat|tx)_[A-Za-z0-9_-]{40,}`},
	// https://www.checklyhq.com/docs/llms-full.txt
	{id: "checkly-api-key", pattern: `(?:cu|sv)_[0-9a-f]{32}`, common: true},
	// https://circleci.com/docs/managing-api-tokens/
	{id: "circleci-token", pattern: `CCI(?:PAT|PRJ)_[A-Za-z0-9_-]{1,64}_[A-Za-z0-9_-]{32,}`},
	// https://github.com/clojars/clojars-web/wiki/Deploying#deploy-tokens
	{id: "clojars-token", pattern: `CLOJARS_[A-Za-z0-9]{60,}`},
	// https://help.cloudsmith.io/docs/api-key
	{id: "cloudsmith-token", pattern: `csa_[A-Za-z0-9]{36,}`},
	// https://configcat.com/docs/sdk-reference/overview/
	{id: "configcat-sdk-key", pattern: `configcat-sdk-1/[A-Za-z0-9_-]{22}/[A-Za-z0-9_-]{22}`},
	// https://github.com/coralogix/cx-cli/blob/master/tests/e2e/harness.rs
	{id: "coralogix-api-key", pattern: `cx[tu]p_[A-Za-z0-9]{20,}`},
	// https://doc.rust-lang.org/cargo/reference/registry-authentication.html
	{id: "crates-io-token", pattern: `cio(?:_tp_)?[A-Za-z0-9]{32}`, common: true},
	// https://docs.datadoghq.com/account_management/personal-access-tokens/
	{id: "datadog-access-token", pattern: `dd[ps]at_[A-Za-z0-9]{10,}_[A-Za-z0-9]{32,}`},
	// https://docs.aws.amazon.com/secretsmanager/latest/userguide/mes-partner-DatadogApplicationKey.html
	{id: "datadog-app-key", pattern: `ddapp_[A-Za-z0-9]{34,}`},
	// https://raw.githubusercontent.com/depot/cli/main/pkg/cmd/ci/migrate.go
	{id: "depot-token", pattern: `depot_(?:org|cijob)_[A-Za-z0-9_-]{20,}`, common: true},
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
	// https://docs.firehydrant.com/docs/fhcli-authentication
	{id: "firehydrant-bot-token", pattern: `fhb-[A-Za-z0-9]{20,}`},
	// https://raw.githubusercontent.com/Flagsmith/flagsmith/main/api/environments/api_keys.py
	{id: "flagsmith-server-key", pattern: `ser\.[A-Za-z0-9]{22}`, common: true},
	// https://raw.githubusercontent.com/go-gitea/gitea/main/models/auth/oauth2.go
	{id: "gitea-oauth-secret", pattern: `gt[ao]_[a-z0-9]{52}`},
	// https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github
	{id: "github-fine-grained-token", pattern: `github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59,}`},
	// https://github.blog/engineering/platform-security/behind-githubs-new-authentication-token-formats/
	{id: "github-token", pattern: `gh[pousr]_[A-Za-z0-9]{32,}`},
	// https://docs.gitlab.com/administration/incoming_email/
	{id: "gitlab-incoming-email-token", pattern: `incoming\+[A-Za-z0-9._-]{1,200}-[0-9]+-(?:glimt-)?[a-z0-9]{20,32}-(?:issue|merge-request)(?:-[0-9]+)?`},
	// https://docs.gitlab.com/security/tokens/#token-prefixes
	{id: "gitlab-token", pattern: `(?:gl(?:pat|ptt|dt|rt|rtr|cbt|ft|soat|imt|agent|oas|ffct|wt)-|GR1348941)[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9]{2}\.?[A-Za-z0-9]{7,16})?`},
	// https://grafana.com/docs/grafana/latest/administration/service-accounts/
	{id: "grafana-token", pattern: `(?:glsa_[A-Za-z0-9]{32,}_[0-9a-fA-F]{8}|glc_[A-Za-z0-9+/=_-]{32,}|eyJrIjoi[A-Za-z0-9+/=_-]{60,120})`},
	// https://www.guardsquare.com/blog/integrating-appsweep-with-jenkins-for-automated-app-security-scanning
	{id: "guardsquare-appsweep-key", pattern: `gs_appsweep_[A-Za-z0-9_-]{20,}`},
	// https://developer.harness.io/docs/platform/automation/api/add-and-manage-api-keys/
	{id: "harness-api-key", pattern: `(?:pat|sat)\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{20,}`},
	// https://raw.githubusercontent.com/hexpm/hexpm/main/lib/hexpm/accounts/key.ex
	{id: "hexpm-api-key", pattern: `hex_[0-9a-f]{40}`, common: true},
	// https://docs.honeycomb.io/get-started/configure/environments/manage-api-keys/
	{id: "honeycomb-api-key", pattern: `hc[a-z](?:(?:i[kc]|lk)_[A-Za-z0-9]{58,}|mk_[A-Za-z0-9]{26}:?[A-Za-z0-9]{32,})`, anchor: `(?:ik|ic|lk|mk)_`, before: 3},
	// https://docs.incident.io/api-reference/api-keys-v1/create.md
	{id: "incident-io-api-key", pattern: `inc_(?:development_)?[0-9a-f]{64}`, ending: true},
	// https://raw.githubusercontent.com/Infisical/infisical/main/backend/src/services/service-token/service-token-service.ts
	{id: "infisical-service-token", pattern: `st\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.[0-9a-f]{32}(?:\.[0-9a-f]{32})?`, ending: true},
	// https://api.intra.42.fr/apidoc/guides/getting_started
	{id: "intra42-client-secret", pattern: `s-s4t2(?:ud|af)-[0-9a-f]{64}`},
	// https://docs.launchdarkly.com/home/account-security/api-access-tokens
	{id: "launchdarkly-key", pattern: `sdk-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`, common: true},
	// https://linear.app/developers/graphql#personal-api-keys
	{id: "linear-token", pattern: `lin_(?:api|oauth)_[A-Za-z0-9]{40,}`},
	// https://docs.mergify.com/api/
	{id: "mergify-key", pattern: `mergify_application_key_[A-Za-z0-9_-]{40,}`},
	// https://docs.mezmo.com/docs/ingestion-key.md
	{id: "mezmo-access-key", pattern: `st[aes]_[0-9a-f]{40}`, ending: true},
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
	// https://packagist.com/docs/composer-authentication
	{id: "packagist-token", pattern: `packagist_(?:ort|out|uut|cut)_[0-9a-f]{68}`},
	// https://developer.pagerduty.com/docs/app-oauth-token
	{id: "pagerduty-oauth-token", pattern: `pdus\+[A-Za-z0-9_-]{20,}`},
	// https://www.browserstack.com/docs/percy/common-issue/common-errors/incorrect-project-type
	{id: "percy-project-token", pattern: `(?:web|auto|app)_[0-9a-f]{64}`, ending: true},
	// https://learning.postman.com/docs/developer/postman-api/authentication/
	{id: "postman-api-key", pattern: `PMAK-[A-Za-z0-9]{24}-[A-Za-z0-9]{34}`},
	// https://docs.prefect.io/v3/manage/cloud/manage-users/api-keys
	{id: "prefect-api-key", pattern: `pn[ub]_[A-Za-z0-9]{36,}`},
	// https://pypi.org/help/#apitoken
	{id: "pypi-token", pattern: `pypi-AgE[A-Za-z0-9_-]{50,}`},
	// https://docs.readme.com/main/reference/authentication
	{id: "readme-api-key", pattern: `rdme_[A-Za-z0-9]{70,}`},
	// https://docs.retool.com/workflows/guides/webhooks
	{id: "retool-workflow-key", pattern: `retool_wk_[A-Za-z0-9]{20,}`},
	// https://docs.rootly.com/api-reference/overview
	{id: "rootly-api-key", pattern: `rootly_[0-9a-fA-F]{64,}`},
	// https://guides.rubygems.org/api-key-scopes/
	{id: "rubygems-api-key", pattern: `rubygems_[0-9a-fA-F]{48,}`},
	// https://docs.sentry.io/api/auth/
	{id: "sentry-token", pattern: `(?:sntrys_[A-Za-z0-9+/=_-]{40,}|sntry[uai]_[0-9a-fA-F]{64})`},
	// https://console.settlemint.com/documentation/building-with-settlemint/dev-tools/application-access-tokens
	{id: "settlemint-token", pattern: `sm_(?:pat|aat|sat)_[A-Za-z0-9]{16,}`},
	// https://skyhook.io: a cluster's key, and the token its connector signs in with
	{id: "skyhook-cluster-key", pattern: `ko_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`},
	{id: "skyhook-agent-token", pattern: `ska_[0-9a-f]{64}`},
	// https://docs.snyk.io/snyk-api/authentication-for-api
	{id: "snyk-token", pattern: `snyk_(?:uat|sat|pat)\.[A-Za-z0-9_-]{6,64}(?:\.[A-Za-z0-9_-]{6,})+`},
	// https://docs.sonarsource.com/sonarqube-server/latest/user-guide/managing-tokens/
	{id: "sonar-token", pattern: `sq[upab]_[A-Za-z0-9]{40,}`},
	// https://sourcegraph.com/docs/cli/how-tos/creating_an_access_token
	{id: "sourcegraph-token", pattern: `(?:sgp_(?:(?:[0-9a-fA-F]{16}|local)_)?[0-9a-fA-F]{40}|slk_[0-9a-fA-F]{64})`},
	// https://docs.stackhawk.com/hawkscan/
	{id: "stackhawk-api-key", pattern: `hawk\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}`, mixed: true},
	// https://raw.githubusercontent.com/praetorian-inc/titus/main/pkg/rule/rules/teamcity.yml
	{id: "teamcity-token", pattern: `eyJ0eXAiOiAiVENWMiJ9\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}`},
	// https://raw.githubusercontent.com/triggerdotdev/trigger.dev/main/packages/core/src/v3/apiKeys.ts
	{id: "trigger-dev-access-token", pattern: `tr_(?:pat|oat)_[0-9A-Za-z]{36,42}`},
	// https://raw.githubusercontent.com/triggerdotdev/trigger.dev/main/packages/core/src/v3/apiKeys.ts
	{id: "trigger-dev-secret-key", pattern: `tr_(?:dev|stg|prod|preview)_(?:sk_)?[0-9A-Za-z]{20,30}`},
	// https://docs.trufflesecurity.com/
	{id: "trufflehog-key", pattern: `thog-(?:key-[0-9a-fA-F]{16,}|secret-[0-9a-fA-F]{32,})`},
	// https://docs.tuist.dev/
	{id: "tuist-token", pattern: `tuist_[0-9A-Za-z]{8}-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}-[0-9A-Za-z]{12}_[A-Za-z0-9+/=]{8,}`},
	// https://www.unkey.com/docs/security/root-keys
	{id: "unkey-key", pattern: `unkey_[A-Za-z0-9]{20,}`},
	// https://docs.getunleash.io/concepts/api-tokens-and-client-keys
	{id: "unleash-token", pattern: `v2_[A-Za-z0-9_-]{22}_[A-Za-z0-9_-]{43}`, common: true},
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
	if !startsJSON(line[j:]) {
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
