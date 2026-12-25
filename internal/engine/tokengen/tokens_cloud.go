package tokengen

// Cloud providers, infrastructure and databases.
var cloudTokens = []*token{
	// https://support.1password.com/secret-key-security/
	{id: "1password-secret-key", pattern: `A3-[A-Z0-9]{6}-(?:[A-Z0-9]{11}|[A-Z0-9]{6}-[A-Z0-9]{5})-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}`, common: true},
	// https://developer.1password.com/docs/service-accounts/security/
	{id: "1password-service-account-token", pattern: `ops_eyJ[A-Za-z0-9+/_-]{157,}={0,2}`},
	// https://age-encryption.org/v1
	{id: "age-secret-key", pattern: `AGE-SECRET-KEY-(?:PQ-)?1[A-Z0-9]{58}`},
	// https://raw.githubusercontent.com/Aiven-Open/mcp-aiven/main/src/security.ts
	{id: "aiven-service-password", pattern: `AVNS_[A-Z_-]{0,10}[a-z0-9][A-Za-z0-9_-]{14,}`},
	// https://techdocs.akamai.com/developer/docs/authenticate-with-edgegrid
	{id: "akamai-edgegrid-token", pattern: `akab-[a-z0-9]{16}-[a-z0-9]{16}`},
	// https://www.alibabacloud.com/help/en/ram/user-guide/create-an-accesskey-pair
	{id: "alibaba-access-key-id", pattern: `LTAI[A-Za-z0-9]{12,24}`, common: true},
	// https://docs.datastax.com/en/astra-db-serverless/administration/manage-application-tokens.html
	{id: "astra-db-token", pattern: `AstraCS:[A-Za-z0-9_-]{24}:[A-Za-z0-9_-]{64,}`},
	// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html
	{id: "aws-access-key-id", pattern: `AKIA[A-Z0-9]{16}`},
	{id: "aws-temporary-key-id", pattern: `(?:ASIA|ABIA|ACCA)[A-Z0-9]{16}`, common: true},
	// https://github.com/microsoft/security-utilities
	{id: "azure-32-byte-key", pattern: `[A-Za-z0-9+/]{33}(?:AIoT|AZEG|AzCa|\+ASb|\+AEh|\+ARm)[A-P][A-Za-z0-9+/]{5}=`, anchor: `(?:AIoT|AZEG|AzCa|\+ASb|\+AEh|\+ARm)`, before: 33},
	// https://github.com/microsoft/security-utilities
	{id: "azure-52-char-key", pattern: `[A-Za-z0-9+/]{42}(?:AzSe|\+ACR)[A-D][A-Za-z0-9+/]{5}`, anchor: `(?:AzSe|\+ACR)`, before: 42},
	// https://github.com/microsoft/security-utilities
	{id: "azure-64-byte-key", pattern: `[A-Za-z0-9+/]{76}(?:APIM|ACDb|\+ABa|\+AMC)[A-Za-z0-9+/]{5}[AQgw]==`, anchor: `(?:APIM|ACDb|\+ABa|\+AMC)`, before: 76},
	// https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app#add-credentials
	{id: "azure-ad-client-secret", pattern: `[A-Za-z0-9_~.]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34}`, anchor: `[0-9]Q~`, before: 3},
	// https://raw.githubusercontent.com/microsoft/security-utilities/main/GeneratedRegexPatterns/PreciselyClassifiedSecurityKeys.json
	{id: "azure-annotated-key", pattern: `[A-Za-z0-9]{52}JQQJ9[9DH][A-Za-z0-9][A-L][A-Za-z0-9]{16}[A-Za-z][A-Za-z0-9]{7}`, anchor: `JQQJ9[9DH]`, before: 52},
	// https://github.com/microsoft/security-utilities
	{id: "azure-function-key", pattern: `[A-Za-z0-9_-]{44}AzFu[A-Za-z0-9_-]{5}[AQgw]==`, anchor: `AzFu`, before: 44},
	// https://raw.githubusercontent.com/microsoft/security-utilities/main/GeneratedRegexPatterns/HighConfidenceSecurityModels.json
	{id: "azure-storage-key", pattern: `[A-Za-z0-9+/]{76}\+ASt[A-Za-z0-9+/]{5}[AQgw]==`, anchor: `\+ASt`, before: 76},
	// https://www.backblaze.com/apidocs/b2-create-key
	{id: "backblaze-b2-application-key", pattern: `K00[0-9][A-Za-z0-9/+]{27}`, common: true},
	// https://clickhouse.com/docs/cloud/manage/openapi
	{id: "clickhouse-cloud-key", pattern: `4b1d[A-Za-z0-9]{38}`, common: true},
	// https://developers.cloudflare.com/fundamentals/api/get-started/keys/
	{id: "cloudflare-api-key", pattern: `cfk_[A-Za-z0-9]{40}[0-9A-Fa-f]{8}`},
	// https://developers.cloudflare.com/fundamentals/api/get-started/create-token/
	{id: "cloudflare-api-token", pattern: `cf[au]t_[A-Za-z0-9]{40}[0-9A-Fa-f]{8}`},
	// https://developers.cloudflare.com/ssl/origin-configuration/origin-ca/
	{id: "cloudflare-origin-ca-key", pattern: `v1\.0-[0-9a-f]{24}-[0-9a-f]{146}`},
	// https://www.cockroachlabs.com/docs/cockroachcloud/cloud-api#authentication
	{id: "cockroachdb-key", pattern: `CCDB1_[A-Za-z0-9]{22}_[A-Za-z0-9]{40}`},
	// https://docs.confluent.io/cloud/current/security/authenticate/workload-identities/service-accounts/api-keys/overview.md
	{id: "confluent-api-secret", pattern: `cflt[A-Za-z0-9+/]{60}`},
	// https://docs.convex.dev/cli/deploy-key-types
	{id: "convex-deploy-key", pattern: `\|eyJ2MiI6[A-Za-z0-9+/_-]{20,}={0,2}`},
	// https://raw.githubusercontent.com/coreweave/terraform-provider-coreweave/main/docs/index.md
	{id: "coreweave-api-token", pattern: `CW-SECRET-[A-Za-z0-9]{20,}`},
	// https://docs.databricks.com/en/dev-tools/auth/pat.html
	{id: "databricks-token", pattern: `(?:dapi|dose)[0-9a-f]{32}(?:-[0-9])?`, ending: true},
	// https://raw.githubusercontent.com/dbt-labs/dbt/main/crates/dbt-platform-auth/README.md
	{id: "dbt-token", pattern: `dbt[cu]_[A-Za-z0-9_-]{20,}`},
	// https://www.defined.net/docs/api/
	{id: "defined-networking-token", pattern: `dnkey-[A-Za-z0-9_=-]{26}-[A-Za-z0-9_=-]{52}`},
	// https://docs.deno.com/subhosting/api/
	{id: "deno-token", pattern: `dd[pw]_[A-Za-z0-9]{36,}`},
	// https://docs.digitalocean.com/reference/api/create-personal-access-token/
	{id: "digitalocean-token", pattern: `do[por]_v1_[0-9a-f]{64}`},
	// https://docs.docker.com/security/for-developers/access-tokens/
	{id: "docker-access-token", pattern: `dckr_(?:pat|oat)_[A-Za-z0-9_-]{27,}`},
	// https://docs.docker.com/engine/swarm/swarm_manager_locking/
	{id: "docker-swarm-key", pattern: `(?:SWMKEY-1-[A-Za-z0-9+/]{40,}={0,2}|SWMTKN-1-[a-z0-9]{50,60}-[a-z0-9]{24,30})`},
	// https://docs.doppler.com/reference/auth-token-formats
	{id: "doppler-token", pattern: `dp\.(?:st\.(?:[a-z0-9_-]{2,35}\.)?|(?:pt|ct|said|sa|scim|audit)\.)[A-Za-z0-9]{40,44}`},
	// https://www.elastic.co/docs/deploy-manage/api-keys/elastic-cloud-api-keys
	{id: "elastic-cloud-key", pattern: `essu_[A-Za-z0-9_-]{60,}={0,2}`},
	// https://community.exoscale.com/api/
	{id: "exoscale-key", pattern: `EXO[A-Za-z0-9]{24,30}`, common: true},
	// https://firebase.google.com/docs/cloud-messaging/auth-server
	{id: "firebase-cloud-messaging-key", pattern: `AAAA[A-Za-z0-9_-]{7}:APA91b[A-Za-z0-9_-]{134}`, anchor: `:APA91b`, before: 11},
	// https://fly.io/docs/security/tokens/
	{id: "flyio-token", pattern: `(?:fm1[ar]?|fm2)_[A-Za-z0-9+/]{62,}={0,2}|fo1_[A-Za-z0-9_-]{43,}`},
	// https://cloud.google.com/docs/authentication/api-keys
	{id: "google-api-key", pattern: `AIza[A-Za-z0-9_-]{35}`},
	// https://developers.google.com/identity/protocols/oauth2
	{id: "google-oauth-client-secret", pattern: `GOCSPX-[A-Za-z0-9_-]{28}`},
	// https://developers.google.com/identity/protocols/oauth2
	{id: "google-oauth-refresh-token", pattern: `1//0[A-Za-z0-9_-]{20,}`, common: true},
	// https://developers.google.com/identity/protocols/oauth2
	{id: "google-oauth-token", pattern: `ya29\.[A-Za-z0-9_.-]{19,}[A-Za-z0-9_-]`},
	// https://devcenter.heroku.com/articles/authentication
	{id: "heroku-api-key", pattern: `HRKU-(?:[A-Za-z0-9_-]{60}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})`},
	// https://raw.githubusercontent.com/influxdata/influxdb/main/influxdb3_catalog/src/catalog.rs
	{id: "influxdb3-token", pattern: `apiv3_[A-Za-z0-9_-]{86}`},
	// https://www.infracost.io/docs/features/cli_commands/#configure
	{id: "infracost-api-key", pattern: `ico-[A-Za-z0-9]{32}`, common: true},
	// https://docs.k3s.io/cli/token
	{id: "k3s-token", pattern: `K10[0-9a-f]{64}::(?:[A-Za-z0-9_-]+:)?[A-Za-z0-9._~+/=-]{8,}`},
	// https://raw.githubusercontent.com/Kong/developer.konghq.com/main/app/_includes/md/mesh/v2/faqs/zone-authentication.md
	{id: "kong-konnect-token", pattern: `[ks]pat_[A-Za-z0-9]{20,}`, ending: true},
	// https://www.mongodb.com/docs/atlas/api/service-accounts-overview/
	{id: "mongodb-atlas-secret", pattern: `mdb_sa_sk_[A-Za-z0-9_-]{40,}`},
	// https://neon.tech/docs/manage/api-keys
	{id: "neon-api-key", pattern: `napi_[A-Za-z0-9]{40,}`},
	// https://raw.githubusercontent.com/netbirdio/netbird/main/management/server/types/personal_access_token.go
	{id: "netbird-token", pattern: `nbp_[A-Za-z0-9]{36}`},
	// https://docs.netlify.com/api/get-started/#authentication
	{id: "netlify-token", pattern: `nf[pcoub]_[A-Za-z0-9]{36,}`},
	// https://raw.githubusercontent.com/ngrok/ngrok-docs/main/iam/access-tokens.mdx
	{id: "ngrok-access-token", pattern: `ngrok_pat_[A-Za-z0-9]{43}`},
	// https://docs.openshift.com/container-platform/latest/authentication/understanding-authentication.html
	{id: "openshift-token", pattern: `sha256~[A-Za-z0-9_-]{43}`},
	// https://planetscale.com/docs/concepts/service-tokens
	{id: "planetscale-token", pattern: `pscale_(?:tkn|pw|oauth_refresh|oauth)_[A-Za-z0-9_.=-]{31,}[A-Za-z0-9_=-]`},
	// https://raw.githubusercontent.com/portainer/portainer/develop/api/apikey/service.go
	{id: "portainer-api-key", pattern: `ptr_[A-Za-z0-9+/]{43}=`, ending: true},
	// https://www.pulumi.com/docs/pulumi-cloud/access-management/access-tokens/
	{id: "pulumi-token", pattern: `pul-[0-9a-f]{40}`},
	// https://raw.githubusercontent.com/rancher/rancher/main/pkg/auth/tokens/manager.go
	{id: "rancher-token", pattern: `token-[a-z0-9]{5}:[a-z0-9]{54}`},
	// https://docs.render.com/api
	{id: "render-api-key", pattern: `rnd_[A-Za-z0-9]{28,}`},
	// https://doc.scalingo.com/platform/cli/start#authentication
	{id: "scalingo-token", pattern: `tk-(?:us|eu|osc-fr1|osc-secnum-fr1)-[A-Za-z0-9_-]{48}`},
	// https://supabase.com/docs/guides/api/api-keys
	{id: "supabase-secret-key", pattern: `sb_secret_[A-Za-z0-9_-]{31,}`},
	// https://supabase.com/docs/reference/api/introduction
	{id: "supabase-token", pattern: `sbp_(?:oauth_)?[0-9a-f]{40}`},
	// https://tailscale.com/kb/1085/auth-keys#key-prefixes
	{id: "tailscale-key", pattern: `tskey-(?:(?:api|auth|client|scim|webhook)-)?[A-Za-z0-9]{6,}-[A-Za-z0-9]{10,}(?:--TL[A-Za-z0-9+/]+-[A-Za-z0-9+/]+)?`},
	// https://www.tencentcloud.com/document/product/598/37140
	{id: "tencent-secret-id", pattern: `AKID(?:[A-Za-z0-9_-]{64}|[A-Za-z0-9]{32})`, common: true},
	// https://developer.hashicorp.com/terraform/cloud-docs/users-teams-organizations/api-tokens
	{id: "terraform-cloud-token", pattern: `[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{59,}[A-Za-z0-9=]`, anchor: `\.atlasv1\.`, before: 14},
	// https://www.tigrisdata.com/docs/llms-full.txt
	{id: "tigris-secret-access-key", pattern: `tsec_[A-Za-z0-9_-]{20,}`},
	// https://www.tinybird.co/docs/forward/administration/tokens/jwt
	{id: "tinybird-token", pattern: `p\.eyJ[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]{20,})?`, ending: true},
	// https://developers.upcloud.com/1.3/1-introduction/#authentication
	{id: "upcloud-token", pattern: `ucat_[A-Za-z0-9]{24,}`},
	// https://upstash.com/docs/blob
	{id: "upstash-blob-token", pattern: `AgAkADAM[A-Za-z0-9+/_-]{128}`},
	// https://upstash.com/docs/box/overall/getstarted
	{id: "upstash-box-key", pattern: `box_[0-9a-f]{64}`, common: true},
	// https://upstash.com/docs/qstash/overall/getstarted
	{id: "upstash-qstash-token", pattern: `eyJVc2VySUQiOi[A-Za-z0-9_-]{112,}=?`},
	// https://docs.val.town/api/authentication/
	{id: "valtown-token", pattern: `vtwn_[A-Za-z0-9_-]{20,}`},
	// https://developer.hashicorp.com/vault/docs/concepts/tokens
	{id: "vault-legacy-token", pattern: `s\.[A-Za-z0-9]{24}`, common: true},
	// https://developer.hashicorp.com/vault/docs/concepts/tokens
	{id: "vault-token", pattern: `hv[sbr]\.[A-Za-z0-9_-]{24,}`},
	// https://vercel.com/changelog/new-token-formats-and-secret-scanning
	{id: "vercel-token", pattern: `vc[piar]_[A-Za-z0-9_-]{24,}`},
	// https://yandex.cloud/en/docs/iam/concepts/authorization/api-key
	{id: "yandex-api-key", pattern: `AQVN[A-Za-z0-9_-]{35,40}`, common: true},
	// https://docs.yandex.cloud/int/en/iam/concepts/authorization/iam-token.md
	{id: "yandex-iam-token", pattern: `t1\.[A-Za-z0-9_-]{20,}={0,2}\.[A-Za-z0-9_-]{86}={0,2}`, ending: true},
	// https://docs.yandex.cloud/int/en/iam/concepts/authorization/oauth-token.md
	{id: "yandex-oauth-token", pattern: `y[0-3]_[A-Za-z0-9_-]{40,}`, common: true, ending: true},
	// https://zuplo.com/docs/articles/api-key-authentication
	{id: "zuplo-key", pattern: `zpka_[a-z0-9]{32}_[0-9a-f]{8}`},
}
