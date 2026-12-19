package engine

import "strings"

// Messaging, payments and other online services.
var serviceTokens = []*token{
	// https://io.adafruit.com/api/docs/#authentication
	{id: "adafruit-io-key", pattern: `aio_[A-Za-z0-9]{28}`, common: true},
	// https://developer.adobe.com/developer-console/docs/guides/authentication/
	{id: "adobe-client-secret", pattern: `p8e-[A-Za-z0-9]{32}`},
	// https://developers.asana.com/docs/personal-access-token
	{id: "asana-token", pattern: `[0-2]/1[0-9]{13,}:[0-9a-fA-F]{32}`},
	// https://authress.io/knowledge-base/docs/authorization/service-clients
	{id: "authress-access-key", pattern: `(?:sc|ext|scauth|authress)_[A-Za-z0-9]{5,30}\.[A-Za-z0-9]{4,6}\.acc[_-][A-Za-z0-9-]{10,32}\.[A-Za-z0-9+/_=-]{30,120}`},
	// https://developer.paypal.com/braintree/docs/guides/extend/oauth/overview
	{id: "braintree-access-token", pattern: `access_token\$(?:production|sandbox)\$[0-9a-z]{1,128}\$[0-9a-f]{25,40}`},
	// https://developers.brevo.com/docs/getting-started
	{id: "brevo-api-key", pattern: `x(?:key|smtp)sib-[0-9a-fA-F]{64}-[A-Za-z0-9]{16,}`},
	// https://cal.com/docs/api-reference/v2/introduction
	{id: "cal-api-key", pattern: `cal_(?:live|test)_[0-9a-fA-F]{32}`},
	// https://www.canva.dev/docs/connect/
	{id: "canva-token", pattern: `cnvca[A-Za-z0-9_-]{51,}`},
	// https://clickup.com/api/developer-portal/authentication/#personal-token
	{id: "clickup-token", pattern: `pk_[0-9]{7,10}_[A-Z0-9]{32}`},
	// https://www.contentful.com/developers/docs/references/authentication/#the-content-management-api
	{id: "contentful-token", pattern: `CFPAT-[A-Za-z0-9_-]{43,}`},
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
	// https://developer.flutterwave.com/docs/authentication
	{id: "flutterwave-key", pattern: `FLWSECK(?:(?:_TEST)?-[0-9a-fA-F]{32}-X|_TEST-[0-9a-fA-F]{12})`},
	// https://developer.frame.io/api/reference/
	{id: "frameio-token", pattern: `fio-u-[A-Za-z0-9_=-]{64,}`},
	// https://documentation.notification.canada.ca/en/start.html
	{id: "gcnotify-api-key", pattern: `gcntfy-[a-z0-9_]{1,64}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`},
	// Highnote: it starts like a Stripe key, but goes on in base64.
	{id: "highnote-key", pattern: `sk_(?:live|test)_[A-Za-z0-9+/]{40,}={0,2}`},
	// https://developers.hubspot.com/docs/apps/legacy-apps/private-apps/overview
	{id: "hubspot-token", pattern: `pat-(?:na1|na2|eu1|ap1)-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`},
	// https://developers.klaviyo.com/en/docs/authenticate
	{id: "klaviyo-api-key", pattern: `pk_(?:[A-Za-z0-9]{6}_)?[A-Za-z0-9]{34,128}`, common: true},
	// https://docs.lob.com/#tag/Authentication
	{id: "lob-api-key", pattern: `(?:live|test)_[0-9a-f]{35}`, common: true},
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
	// https://docs.midtrans.com/docs/access-keys
	{id: "midtrans-key", pattern: `Mid-server-[A-Za-z0-9_-]{16,}`},
	// https://docs.nightfall.ai/docs/creating-an-api-key
	{id: "nightfall-api-key", pattern: `NF-[A-Za-z0-9]{32}`, ending: true},
	// https://documentation.onesignal.com/docs/keys-and-ids
	{id: "onesignal-api-key", pattern: `os_v2_(?:app|org)_[A-Za-z2-7]{103,}`},
	// https://www.ory.sh/docs/concepts/personal-access-token
	{id: "ory-api-key", pattern: `ory_(?:pat|apikey|wak)_[A-Za-z0-9]{32,}`},
	// https://developer.paddle.com/api-reference/about/authentication
	{id: "paddle-api-key", pattern: `pdl_(?:live|sdbx)_apikey_[A-Za-z0-9]{26}_[A-Za-z0-9]{22}_[A-Za-z0-9]{3}`},
	// https://docs.withpersona.com/docs/api-keys
	{id: "persona-api-key", pattern: `persona_(?:production|sandbox)_[A-Za-z0-9_-]{20,}`},
	// https://plaid.com/docs/api/items/
	{id: "plaid-access-token", pattern: `access-(?:production|sandbox|development)-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`},
	// https://polar.sh/docs/integrate/oat
	{id: "polar-token", pattern: `polar_(?:oat_[A-Za-z0-9]{43,}|(?:pat|at)_[A-Za-z0-9_-]{20,})`},
	// https://posthog.com/docs/api#private-endpoint-authentication
	{id: "posthog-api-key", pattern: `phx_[A-Za-z0-9_-]{41,}`},
	// https://docs.ramp.com/developer-api/v1/overview/authentication
	{id: "ramp-api-secret", pattern: `ramp_sec_[A-Za-z0-9]{48,}`},
	// https://resend.com/docs/dashboard/api-keys/introduction
	{id: "resend-api-key", pattern: `re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}`},
	// https://help.salesforce.com/s/articleView?id=sf.remoteaccess_oauth_tokens_tips.htm
	{id: "salesforce-access-token", pattern: `00[A-Za-z0-9]{13}!AQ[A-Za-z0-9._-]{78,}`, anchor: `!AQ`, before: 15},
	// https://segment.com/docs/api/public-api/
	{id: "segment-token", pattern: `sgp_[A-Za-z0-9]{64}`},
	// https://www.twilio.com/docs/sendgrid/ui/account-and-settings/api-keys
	{id: "sendgrid-api-key", pattern: `SG\.[A-Za-z0-9_-]{20,24}\.[A-Za-z0-9_-]{34,48}`, common: true},
	// https://docs.goshippo.com/docs/guides_general/authentication/
	{id: "shippo-api-token", pattern: `shippo_(?:live|test)_[0-9a-fA-F]{40,}`},
	// https://shopify.dev/docs/apps/build/authentication-authorization/access-tokens
	{id: "shopify-token", pattern: `shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32,}`},
	// https://docs.slack.dev/authentication/tokens/
	{id: "slack-token", pattern: `(?:(?:xox[abcoprs]|xwfp|xoxe(?:\.xox[bp])?)-[A-Za-z0-9_-]{20,}|xapp-[0-9]+-[A-Za-z0-9_-]{20,}|xoxd-[A-Za-z0-9%/+_=-]{80,})`},
	// https://developer.squareup.com/docs/build-basics/access-tokens
	{id: "square-token", pattern: `(?:sq0csp-[A-Za-z0-9_-]{43,}|sq0atp-[A-Za-z0-9_-]{22,}|EAAA[A-Za-z0-9_-]{56,64})`, ending: true},
	// https://docs.stripe.com/api/payment_intents/object
	{id: "stripe-client-secret", pattern: `(?:pi|seti)_[A-Za-z0-9]{16,32}_secret_[A-Za-z0-9]{24,}`},
	// https://docs.stripe.com/keys
	{id: "stripe-key", pattern: `(?:(?:[sr]k_(?:live|test|prod)|sk_org(?:_live|_test)?)_[A-Za-z0-9]{24,}|ek_(?:live|test)_[A-Za-z0-9_-]{24,})`, ending: true},
	// https://docs.stripe.com/webhooks/signature
	{id: "stripe-webhook-secret", pattern: `whsec_[A-Za-z0-9]{32,}`},
	// https://stytch.com/docs/guides/quickstarts/api
	{id: "stytch-secret", pattern: `secret-(?:live|test)-[A-Za-z0-9_=-]{40,}`},
	// https://www.twilio.com/docs/iam/api-keys
	{id: "twilio-api-key", pattern: `SK[0-9a-fA-F]{32}`, common: true},
	// https://www.typeform.com/developers/get-started/personal-access-token/
	{id: "typeform-token", pattern: `tfp_[A-Za-z0-9_=-]{40,}`},
	// https://docs.ubidots.com/reference/authentication
	{id: "ubidots-token", pattern: `BBFF-[A-Za-z0-9]{30,}`, ending: true},
	// https://docs.voiceflow.com/reference/authentication
	{id: "voiceflow-api-key", pattern: `VF\.(?:(?:DM|WS)\.)?[0-9a-fA-F]{24}\.[A-Za-z0-9]{16}`},
	// https://docs.workato.com/workato-api.html
	{id: "workato-token", pattern: `wrka(?:[a-z]{2})?-eyJ[A-Za-z0-9_-]{8,128}\.[A-Za-z0-9_-]{16,256}\.[A-Za-z0-9_-]{32,}`},
	// https://docs.xendit.co/api-reference/
	{id: "xendit-api-key", pattern: `xnd_(?:production|development)_[A-Za-z0-9]{40,}`},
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
