package engine

import "strings"

// Messaging, payments and other online services.
var serviceTokens = []*token{
	// https://io.adafruit.com/api/docs/#authentication
	{id: "adafruit-io-key", pattern: `aio_[A-Za-z0-9]{28}`, common: true},
	// https://developer.adobe.com/developer-console/docs/guides/authentication/
	{id: "adobe-client-secret", pattern: `p8e-[A-Za-z0-9]{32}`},
	// https://github.com/AgoraIO/Tools/blob/master/DynamicKey/AgoraDynamicKey/go/src/accesstoken2/accesstoken.go
	{id: "agora-access-token", pattern: `007eJ[A-Za-z0-9+/]{60,}={0,2}`},
	// https://tryalvin.com/docs/getting-started/quickstart
	{id: "alvin-key", pattern: `elyxir_[0-9a-fA-F]{64}`},
	// https://docs.asaas.com/docs/authentication-2
	{id: "asaas-api-key", pattern: `\$aact_(?:prod|hmlg)_[A-Za-z0-9_-]{20,}`},
	// https://developers.asana.com/docs/personal-access-token
	{id: "asana-token", pattern: `[0-2]/1[0-9]{13,}:[0-9a-fA-F]{32}`},
	// https://authress.io/knowledge-base/docs/authorization/service-clients
	{id: "authress-access-key", pattern: `(?:sc|ext|scauth|authress)_[A-Za-z0-9]{5,30}\.[A-Za-z0-9]{4,6}\.acc[_-][A-Za-z0-9-]{10,32}\.[A-Za-z0-9+/_=-]{30,120}`},
	// https://besttime.app/api/v1/docs
	{id: "besttime-private-key", pattern: `pri_[0-9a-f]{32}`, ending: true},
	// https://developer.paypal.com/braintree/docs/guides/extend/oauth/overview
	{id: "braintree-access-token", pattern: `access_token\$(?:production|sandbox)\$[0-9a-z]{1,128}\$[0-9a-f]{25,40}`},
	// https://developers.brevo.com/docs/getting-started
	{id: "brevo-api-key", pattern: `x(?:key|smtp)sib-[0-9a-fA-F]{64}-[A-Za-z0-9]{16,}`},
	// https://cal.com/docs/api-reference/v2/introduction
	{id: "cal-api-key", pattern: `cal_(?:live|test)_[0-9a-fA-F]{32}`},
	// https://www.canva.dev/docs/connect/
	{id: "canva-token", pattern: `cnvca[A-Za-z0-9_-]{51,}`},
	// https://forum.cfx.re/t/introducing-a-new-server-key-format/3598425
	{id: "cfx-server-key", pattern: `cfxk_[A-Za-z0-9]{16,}_[A-Za-z0-9]{4,}`},
	// https://github.com/checkout/checkout-sdk-go/blob/master/configuration/key_patterns.go
	{id: "checkout-com-key", pattern: `sk_(?:sbox_)?[a-z0-9]{26}[a-z0-9*#$=]`, common: true},
	// https://github.com/checkout/checkout-sdk-go/blob/master/configuration/key_patterns.go
	{id: "checkout-com-legacy-key", pattern: `sk_(?:test_)?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`, common: true},
	// https://clickup.com/api/developer-portal/authentication/#personal-token
	{id: "clickup-token", pattern: `pk_[0-9]{7,10}_[A-Z0-9]{32}`},
	// https://www.contentful.com/developers/docs/references/authentication/#the-content-management-api
	{id: "contentful-token", pattern: `CFPAT-[A-Za-z0-9_-]{43,}`},
	// https://github.com/trycourier/courier-web/blob/main/designer/.env.example
	{id: "courier-api-key", pattern: `pk_prod_[A-Z0-9]{28}`},
	// https://docs.databento.com/api-reference-historical/basics/authentication
	{id: "databento-key", pattern: `db-[A-Za-z0-9]{29}`, mixed: true},
	// https://discord.com/developers/docs/reference#authentication
	{id: "discord-bot-token", pattern: `[MNO][TDjz][AEIMQUYcgk][A-Za-z0-9_-]{21,25}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,38}`},
	// https://developers.dropbox.com/oauth-guide
	{id: "dropbox-token", pattern: `sl\.(?:u\.)?[A-Za-z0-9_-]{100,}`},
	// https://dub.co/docs/api-reference/tokens
	{id: "dub-api-key", pattern: `dub_[A-Za-z0-9]{24,}`, common: true},
	// https://duffel.com/docs/api/overview/making-requests/authentication
	{id: "duffel-token", pattern: `duffel_(?:live|test)_[A-Za-z0-9_=-]{43,}`},
	// https://docs.easypost.com/docs/api-keys
	{id: "easypost-api-key", pattern: `EZ[AT]K[A-Za-z0-9]{54,}`, common: true},
	// https://developers.facebook.com/docs/facebook-login/guides/access-tokens/
	{id: "facebook-access-token", pattern: `EAA[A-Za-z0-9]{80,}`, common: true},
	// https://docs.fleetbase.io/developers/api
	{id: "fleetbase-secret-key", pattern: `flb_(?:live|test)_[A-Za-z0-9]{20,}`},
	// https://developer.flutterwave.com/docs/authentication
	{id: "flutterwave-key", pattern: `FLWSECK(?:(?:_TEST)?-[0-9a-fA-F]{32}-X|_TEST-[0-9a-fA-F]{12})`},
	// https://www.flyn.to/docs/authentication
	{id: "flyn-key", pattern: `flyn_sk_live_[0-9a-fA-F]{64}`},
	// https://developer.frame.io/api/reference/
	{id: "frameio-token", pattern: `fio-u-[A-Za-z0-9_=-]{64,}`},
	// https://developer.fullstory.com/server/v2/authentication/
	{id: "fullstory-api-key", pattern: `(?:na1|eu1)\.[A-Za-z0-9+/]{40,}`, mixed: true},
	// https://documentation.notification.canada.ca/en/start.html
	{id: "gcnotify-api-key", pattern: `gcntfy-[a-z0-9_]{1,64}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`},
	// https://documentation.sailpoint.com/entro/help/supported-secrets/specific-secrets/gitbook-api-key.html
	{id: "gitbook-api-token", pattern: `gb_api_[A-Za-z0-9]{20,}`},
	// https://docs.gocardless.com/docs/api-reference/oauth-reference.md
	{id: "gocardless-access-token", pattern: `live_[A-Za-z0-9_-]{40}`, common: true},
	// https://raw.githubusercontent.com/juanfont/headscale/main/hscontrol/db/api_key.go
	{id: "headscale-key", pattern: `hskey-(?:api|auth)-[A-Za-z0-9_-]{24,}`, ending: true},
	// https://docs.gitguardian.com/secrets-detection/secrets-detection-engine/detectors/specifics/heartland_apikey
	{id: "heartland-secret-key", pattern: `skapi_(?:cert|prod)_[A-Za-z0-9_-]{20,}`},
	// Highnote: it starts like a Stripe key, but goes on in base64.
	{id: "highnote-key", pattern: `sk_(?:live|test)_[A-Za-z0-9+/]{40,}={0,2}`},
	// https://developers.hubspot.com/docs/apps/legacy-apps/private-apps/overview
	{id: "hubspot-token", pattern: `pat-(?:na1|na2|eu1|ap1)-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`},
	// https://developers.intercom.com/docs/build-an-integration/learn-more/authentication/setting-up-oauth
	{id: "intercom-access-token", pattern: `dG9rO[A-Za-z0-9+/]{50,}={0,2}`},
	// https://raw.githubusercontent.com/karakeep-app/karakeep/main/packages/trpc/auth.ts
	{id: "karakeep-api-key", pattern: `ak2_[0-9a-f]{20}_[0-9a-f]{32}`},
	// https://developers.klaviyo.com/en/docs/authenticate
	{id: "klaviyo-api-key", pattern: `pk_(?:[A-Za-z0-9]{6}_)?[A-Za-z0-9]{34,128}`, common: true},
	// https://docs.knock.app/developer-tools/service-tokens
	{id: "knock-service-token", pattern: `knock_st_[A-Za-z0-9_-]{20,}`},
	// https://github.com/lichess-org/scalalib/blob/master/lila/src/main/scala/net.scala
	{id: "lichess-token", pattern: `li[op]_[A-Za-z0-9]{20,}`, ending: true},
	// https://docs.lightfield.app/using-the-api/leaked-api-key-remediation/index.md
	{id: "lightfield-key", pattern: `sk_lf_[A-Za-z0-9_-]{20,}`, ending: true},
	// https://docs.lob.com/#tag/Authentication
	{id: "lob-api-key", pattern: `(?:live|test)_[0-9a-f]{35}`, common: true},
	// https://loops.so/docs/llms-full.txt
	{id: "loops-api-key", pattern: `loops_ak_[0-9A-Za-z]{48}_[0-9A-Za-z]{6}`},
	// https://mailchimp.com/developer/marketing/guides/quick-start/#generate-your-api-key
	{id: "mailchimp-api-key", pattern: `[0-9a-fA-F]{32}-us[0-9]{1,3}`, anchor: `-us[0-9]`, before: 32, common: true},
	// https://developers.mailersend.com/general.html#api-tokens
	{id: "mailersend-api-token", pattern: `mlsn\.[A-Za-z0-9]{30,}`},
	// https://documentation.mailgun.com/docs/mailgun/api-reference/authentication/
	{id: "mailgun-api-key", pattern: `key-[0-9a-f]{32}`, common: true},
	// https://docs.mapbox.com/api/accounts/tokens/
	{id: "mapbox-secret-token", pattern: `sk\.eyJ[A-Za-z0-9_-]{15,300}\.[A-Za-z0-9_-]{20,}`},
	// https://dev.maxmind.com/geoip/updating-databases#license-keys
	{id: "maxmind-license-key", pattern: `[A-Za-z0-9]{6}_[A-Za-z0-9]{29}_mmk`, anchor: `_mmk`, before: 36},
	// https://www.mercadopago.com.br/developers/en/reference/authentication/oauth/_oauth_token/post
	{id: "mercadopago-access-token", pattern: `(?:APP_USR|TEST)-[0-9]{6,20}-[0-9]{6}-[0-9A-Za-z_]{20,}-[0-9]{5,}`, ending: true},
	// https://docs.mercury.com/docs/getting-started
	{id: "mercury-api-token", pattern: `mercury_production_[a-z]{2,6}_[A-Za-z0-9]{30,}_yrucrem`},
	// https://docs.midtrans.com/docs/access-keys
	{id: "midtrans-key", pattern: `Mid-server-[A-Za-z0-9_-]{16,}`},
	// https://www.mintlify.com/docs/api/introduction
	{id: "mintlify-key", pattern: `mint_(?:dsc_)?[A-Za-z0-9]{20,}`, mixed: true},
	// https://developers.miro.com/docs/getting-started-with-oauth
	{id: "miro-token", pattern: `eyJtaXJvLm9yaWdpbiI6[A-Za-z0-9]{6,20}_[A-Za-z0-9_-]{27,}`},
	// https://docs.mollie.com/reference/authentication
	{id: "mollie-api-key", pattern: `(?:live|access)_[A-Za-z0-9]{30}`, common: true},
	// https://github.com/n8n-io/n8n/blob/n8n%401.20.0/packages/cli/src/controllers/me.controller.ts
	{id: "n8n-legacy-api-key", pattern: `n8n_api_[0-9a-f]{80}`},
	// https://docs.nightfall.ai/docs/creating-an-api-key
	{id: "nightfall-api-key", pattern: `NF-[A-Za-z0-9]{32}`, ending: true},
	// https://raw.githubusercontent.com/binwiederhier/ntfy/main/user/manager.go
	{id: "ntfy-token", pattern: `tk_[A-Za-z0-9]{29}`, mixed: true},
	// https://docs.gitguardian.com/secrets-detection/secrets-detection-engine/detectors/specifics/nylas_api_key
	{id: "nylas-api-key", pattern: `nyk_[A-Za-z0-9_]{40,}`},
	// https://documentation.onesignal.com/docs/keys-and-ids
	{id: "onesignal-api-key", pattern: `os_v2_(?:app|org)_[A-Za-z2-7]{103,}`},
	// https://documentation.identity.entrust.com/api/latest/
	{id: "onfido-api-token", pattern: `api_(?:live|sandbox)\.[A-Za-z0-9_-]{20,}`},
	// https://www.ory.sh/docs/concepts/personal-access-token
	{id: "ory-api-key", pattern: `ory_(?:pat|apikey|wak)_[A-Za-z0-9]{32,}`},
	// https://raw.githubusercontent.com/outline/openapi/main/spec3.yml
	{id: "outline-api-key", pattern: `ol_api_[A-Za-z0-9]{38}`},
	// https://developer.paddle.com/api-reference/about/authentication
	{id: "paddle-api-key", pattern: `pdl_(?:live|sdbx)_apikey_[A-Za-z0-9]{26}_[A-Za-z0-9]{22}_[A-Za-z0-9]{3}`},
	// https://pangea.cloud/docs/vault/credentials
	{id: "pangea-token", pattern: `pts_[a-z0-9]{20,}`, ending: true},
	// https://developer.paypal.com/api/rest/authentication/
	{id: "paypal-access-token", pattern: `A21AA[A-Za-z0-9_-]{60,}`, common: true},
	// https://docs.withpersona.com/docs/api-keys
	{id: "persona-api-key", pattern: `persona_(?:production|sandbox)_[A-Za-z0-9_-]{20,}`},
	// https://docs.pinboard.ai/docs/developers/api-tokens
	{id: "pinboard-ai-token", pattern: `pb_live_[0-9a-fA-F]{64}`},
	// https://developers.pinterest.com/docs/getting-started/set-up-authentication-and-authorization/
	{id: "pinterest-access-token", pattern: `pina_[A-Za-z0-9_-]{20,}`},
	// https://plaid.com/docs/api/items/
	{id: "plaid-access-token", pattern: `access-(?:production|sandbox|development)-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`},
	// https://raw.githubusercontent.com/makeplane/plane/preview/apps/api/plane/db/models/api.py
	{id: "plane-api-token", pattern: `plane_api_[0-9a-f]{32}`},
	// https://polar.sh/docs/integrate/oat
	{id: "polar-token", pattern: `polar_(?:oat_[A-Za-z0-9]{43,}|(?:pat|at)_[A-Za-z0-9_-]{20,})`},
	// https://github.com/polarsource/polar
	{id: "polar-session-token", pattern: `polar_(?:cs|crt|ac|cst|us|mst|rt_[uo])_[A-Za-z0-9]{40,}`},
	// https://posthog.com/docs/api#private-endpoint-authentication
	{id: "posthog-api-key", pattern: `phx_[A-Za-z0-9_-]{41,}`},
	// https://github.com/PostHog/posthog/blob/master/posthog/models/utils.py
	{id: "posthog-secret-key", pattern: `ph[sar]_[A-Za-z0-9]{40,}`},
	// https://github.com/pubnub/dart/blob/master/.scripts/agent-check.sh
	{id: "pubnub-secret-key", pattern: `sec-c-[A-Za-z0-9]{40,}`},
	// https://pydantic.dev/docs/ai/overview/gateway/index.md
	{id: "pydantic-logfire-key", pattern: `pylf_v[0-9]+_[A-Za-z0-9_]{24,}`},
	// https://upstash.com/docs/qstash/howto/signature
	{id: "qstash-signing-key", pattern: `sig_[A-Za-z0-9]{24,}`, common: true, ending: true},
	// https://docs.ramp.com/developer-api/v1/overview/authentication
	{id: "ramp-api-secret", pattern: `ramp_sec_[A-Za-z0-9]{48,}`},
	// https://resend.com/docs/dashboard/api-keys/introduction
	{id: "resend-api-key", pattern: `re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}`},
	// https://docs.gitguardian.com/secrets-detection/secrets-detection-engine/detectors/specifics/riot_games_apikey
	{id: "riot-api-key", pattern: `RGAPI-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`},
	// https://help.salesforce.com/s/articleView?id=sf.remoteaccess_oauth_tokens_tips.htm
	{id: "salesforce-access-token", pattern: `00[A-Za-z0-9]{13}!AQ[A-Za-z0-9._-]{78,}`, anchor: `!AQ`, before: 15},
	// https://segment.com/docs/api/public-api/
	{id: "segment-token", pattern: `sgp_[A-Za-z0-9]{64}`},
	// https://www.twilio.com/docs/sendgrid/ui/account-and-settings/api-keys
	{id: "sendgrid-api-key", pattern: `SG\.[A-Za-z0-9_-]{20,24}\.[A-Za-z0-9_-]{34,48}`, common: true},
	// https://docs.goshippo.com/docs/guides_general/authentication/
	{id: "shippo-api-token", pattern: `shippo_(?:live|test)_[0-9a-fA-F]{40,}`},
	// https://github.com/Shopify/cli
	{id: "shopify-identity-token", pattern: `atkn_[0-9]+\.[A-Za-z0-9_~+/-]{16,}(?:\.[A-Za-z0-9_~+/-]+)*={0,2}`},
	// https://shopify.dev/docs/apps/build/authentication-authorization/access-tokens
	{id: "shopify-token", pattern: `shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32,}`},
	// https://github.com/Shopify/cli
	{id: "shopify-app-token", pattern: `shp(?:rt|sb|tka|ua)_[A-Za-z0-9]{16,}`},
	// https://docs.slack.dev/authentication/tokens/
	{id: "slack-token", pattern: `(?:(?:xox[abcoprs]|xwfp|xoxe(?:\.xox[bp])?)-[A-Za-z0-9_-]{20,}|xapp-[0-9]+-[A-Za-z0-9_-]{20,}|xoxd-[A-Za-z0-9%/+_=-]{80,})`},
	// https://developer.squareup.com/docs/build-basics/access-tokens
	{id: "square-token", pattern: `(?:sq0csp-[A-Za-z0-9_-]{43,}|sq0atp-[A-Za-z0-9_-]{22,}|EAAA[A-Za-z0-9_-]{56,64})`, ending: true},
	// https://docs.stripe.com/api/payment_intents/object
	{id: "stripe-client-secret", pattern: `(?:pi|seti)_[A-Za-z0-9]{16,32}_secret_[A-Za-z0-9]{24,}`},
	// https://docs.stripe.com/keys
	{id: "stripe-key", pattern: `(?:(?:[sr]k_(?:live|test|prod)|sk_org(?:_live|_test)?)_[A-Za-z0-9]{24,}|ek_(?:live|test)_[A-Za-z0-9_-]{24,})`, ending: true},
	// https://stytch.com/docs/guides/quickstarts/api
	{id: "stytch-secret", pattern: `secret-(?:live|test)-[A-Za-z0-9_=-]{40,}`},
	// https://github.com/betterleaks/betterleaks/blob/main/rules/telnyx.go
	{id: "telnyx-api-key", pattern: `KEY0[0-9A-Z]{31}_[A-Za-z0-9_-]{22,}`},
	// https://developers.tiktok.com/doc/display-api-get-started
	{id: "tiktok-token", pattern: `(?:act|rft|clt)\.[A-Za-z0-9]{40,}`, common: true},
	// https://help.toksta.com/public-api/authentication/
	{id: "toksta-key", pattern: `tk_live_[0-9a-fA-F]{48}`},
	// https://www.twilio.com/docs/iam/api-keys
	{id: "twilio-api-key", pattern: `SK[0-9a-fA-F]{32}`, common: true},
	// https://www.typeform.com/developers/get-started/personal-access-token/
	{id: "typeform-token", pattern: `tfp_[A-Za-z0-9_=-]{40,}`},
	// https://docs.ubidots.com/reference/authentication
	{id: "ubidots-token", pattern: `BBFF-[A-Za-z0-9]{30,}`, ending: true},
	// https://raw.githubusercontent.com/go-vikunja/vikunja/main/pkg/models/api_tokens.go
	{id: "vikunja-api-token", pattern: `tk_[0-9a-f]{40}`, common: true, ending: true},
	// https://docs.voiceflow.com/reference/authentication
	{id: "voiceflow-api-key", pattern: `VF\.(?:(?:DM|WS)\.)?[0-9a-fA-F]{24}\.[A-Za-z0-9]{16}`},
	// https://docs.wave.com/payout
	{id: "wave-api-key", pattern: `wave_sn_(?:prod|AKS)_[A-Za-z0-9]{20,}`},
	// https://github.com/woocommerce/woocommerce/blob/trunk/plugins/woocommerce/includes/class-wc-auth.php
	{id: "woocommerce-consumer-secret", pattern: `cs_[0-9a-f]{40}`, common: true},
	// Stripe, Clerk, Resend, Svix and others: https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md
	{id: "webhook-signing-secret", pattern: `whsec_[A-Za-z0-9+/]{32,}={0,2}`},
	// https://docs.workato.com/workato-api.html
	{id: "workato-token", pattern: `wrka(?:[a-z]{2})?-eyJ[A-Za-z0-9_-]{8,128}\.[A-Za-z0-9_-]{16,256}\.[A-Za-z0-9_-]{32,}`},
	// https://docs.x.com/fundamentals/authentication/oauth-2-0/bearer-tokens
	{id: "x-bearer-token", pattern: `AAAAAAAAAAAAAAAAAAAA[A-Za-z0-9%]{16,80}%3D[A-Za-z0-9]{40,}`},
	// https://docs.xendit.co/api-reference/
	{id: "xendit-api-key", pattern: `xnd_(?:production|development)_[A-Za-z0-9]{40,}`},
	// https://docs.yandex.cloud/int/en/smartcaptcha/concepts/keys.md
	{id: "yandex-smartcaptcha-server-key", pattern: `ysc2_[A-Za-z0-9_-]{20,}`},
	// https://www.zoho.com/accounts/protocol/oauth/web-apps/access-token.html
	{id: "zoho-oauth-token", pattern: `1000\.[0-9a-f]{32}\.[0-9a-f]{32}`},
}

// telegramDetector finds the tokens of Telegram bots: 123456789:A and 34 more.
// https://core.telegram.org/bots/api#authorizing-your-bot
func telegramDetector() detector {
	return detector{
		id:      "telegram-bot-token",
		anchors: prefixes(":A[A-Za-z0-9_-]"),
		match: func(line string, from, at int, out []Finding) ([]Finding, int) {
			start, end := at, at+1
			for start > from && isDigit(line[start-1]) {
				start--
			}
			for end < len(line) && isBase64URL(line[end]) {
				end++
			}
			body := line[at+1 : end]
			if at-start < 5 || at-start > 12 || !startsAt(line, start) && !strings.HasSuffix(line[:start], "bot") || len(body) < 34 || len(body) > 45 || isName(body) || !contentOf(body).digit && !isMixedCase(body) {
				return out, at + 1
			}
			return append(out, Finding{Start: start, End: end}), end
		},
	}
}
