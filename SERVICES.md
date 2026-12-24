# API keys and tokens that redact recognizes, by service

We test token formats and credential fields across **1,061 services**. To check what gets hidden, look for your service under [token formats](#known-by-format), [setting names](#known-by-name) or [connector fields](#connector-fields).

- For **316 services**, we recognize at least one token format without a field name. Tests cover the rules, which some services share.
- For **249 more**, tests use named settings such as `DEEPGRAM_API_KEY`.
- Another [496 integrations](#connector-fields) use 132 distinct field paths. The same rule can cover many products.

A bare value may stay visible when the field name is missing. Even for a service with a known format, other token types can look different. For example, we tested current Apertis standard, subscription and organization keys, and current ModelSite and Sandbase keys. Older versions and Apertis admin keys may need a field name.

Unlisted services can work too. `redact` goes by words such as `password`, `secret`, `token` and `api_key` in a name, whatever the product: `ACME_API_KEY=…` is hidden too. So are passwords in URLs and connection strings of any database, JSON Web Tokens, private keys, `Authorization` headers and Kubernetes Secrets. Publishable keys are left as they are, and so are most ids; an AWS access key id is hidden, as it belongs to one secret key.

Is one missing? A token format is [one line of code](CONTRIBUTING.md).

## Known by format

The names of the rules are what `redact --explain` prints. Services that use the same format share a rule.

### AI

| Service | Rules |
|---|---|
| Alibaba Model Studio (Qwen) | `openai-legacy-key`, `alibaba-model-studio-key` |
| Amazon Bedrock | `aws-bedrock-key`, `aws-bedrock-short-term-key` |
| Amp | `amp-access-token` |
| Anthropic | `anthropic-key` |
| Apertis | `apertis-key` |
| Apify | `apify-token` |
| Azure OpenAI | `azure-annotated-key` |
| Baidu Qianfan | `baidu-qianfan-key` |
| Baseten | `baseten-key` |
| Bifrost | `bifrost-virtual-key` |
| Black Forest Labs | `bfl-api-key` |
| Blaxel | `blaxel-key` |
| Braintrust | `braintrust-service-token`, `openai-legacy-key` |
| Browserbase | `browserbase-key` |
| Cartesia | `cartesia-key` |
| Cerebras | `cerebras-key` |
| Cohere | `cohere-key` |
| Composio | `composio-key` |
| Cursor | `cursor-key` |
| Daytona | `daytona-key` |
| DeepSeek | `openai-legacy-key` |
| Draven AI | `draven-key` |
| E2B | `e2b-key` |
| ElevenLabs | `elevenlabs-key` |
| Firecrawl | `firecrawl-key` |
| Fireworks AI | `fireworks-key` |
| Google Gemini | `google-gemini-key`, `google-api-key` |
| Groq | `groq-key` |
| Hack Club AI | `hackclub-ai-key` |
| Helicone | `helicone-key` |
| Hugging Face | `huggingface-token`, `huggingface-org-token` |
| Jina AI | `jina-key` |
| Labelbox | `labelbox-key` |
| Langfuse | `langfuse-secret-key` |
| LangSmith | `langsmith-key` |
| LiteLLM | `openai-legacy-key` |
| LlamaCloud | `llamacloud-key` |
| Lovable | `lovable-api-key` |
| Mem0 | `mem0-key` |
| MiniMax | `minimax-key` |
| ModelSite | `modelsite-key` |
| Moonshot AI (Kimi) | `openai-legacy-key`, `kimi-code-key` |
| NVIDIA NIM | `nvidia-key` |
| Open WebUI | [`openai-legacy-key`](https://docs.openwebui.com/features/authentication-access/api-keys/) |
| OpenAI | `openai-key`, `openai-legacy-key` |
| OpenRouter | `openrouter-key` |
| Perplexity | `perplexity-key` |
| Pinecone | `pinecone-key` |
| Qdrant Cloud | `jwt` |
| Replicate | `replicate-token` |
| Retell AI | `retell-key` |
| RunPod | `runpod-key` |
| Runway | `runway-api-key` |
| Sandbase | [`openai-legacy-key`](https://sandbase.ai/docs/getting-started/api-keys) |
| Stability AI | `openai-legacy-key` |
| Steel | `steel-api-key` |
| Tavily | `tavily-key` |
| TeroAI | `teroai-key` |
| Together AI | `together-key` |
| TokenSkiff | `tokenskiff-key` |
| Voiceflow | `voiceflow-api-key` |
| Voyage AI | `voyage-key`, `voyage-atlas-key` |
| Weights & Biases | `wandb-key` |
| xAI | `xai-key` |

### Cloud and hosting

| Service | Rules |
|---|---|
| Akamai | `akamai-edgegrid-token` |
| Alibaba Cloud | `alibaba-access-key-id` |
| AWS | `aws-access-key-id`, `aws-temporary-key-id`, `signed-url` |
| Backblaze B2 | `backblaze-b2-application-key` |
| Cloudflare | `cloudflare-api-key`, `cloudflare-api-token`, `cloudflare-origin-ca-key` |
| Cloudinary | `url-password` |
| CoreWeave | `coreweave-api-token` |
| Deno Deploy | `deno-token` |
| DigitalOcean | `digitalocean-token` |
| Exoscale | `exoscale-key` |
| Firebase | `firebase-cloud-messaging-key` |
| Fly.io | `flyio-token` |
| Google Cloud | `google-api-key`, `google-oauth-token`, `google-oauth-client-secret`, `google-oauth-refresh-token` |
| Heroku | `heroku-api-key` |
| Microsoft Azure | `azure-ad-client-secret`, `azure-annotated-key`, `azure-64-byte-key`, `azure-32-byte-key`, `azure-52-char-key`, `azure-function-key` |
| Netlify | `netlify-token` |
| Northflank | `jwt` |
| Oracle Cloud | `private-key`, `openai-legacy-key` |
| Render | `render-api-key` |
| Scalingo | `scalingo-token` |
| Supabase | `supabase-secret-key`, `supabase-token` |
| Tencent Cloud | `tencent-secret-id` |
| Tigris | `tigris-secret-access-key` |
| UpCloud | `upcloud-token` |
| Val Town | `valtown-token` |
| Vercel | `vercel-token`, `vercel-ai-gateway-key` |
| Yandex Cloud | `yandex-api-key`, `yandex-iam-token`, `yandex-oauth-token`, `yandex-smartcaptcha-server-key` |

### Databases and data

| Service | Rules |
|---|---|
| Aiven | `aiven-service-password` |
| Astronomer | `jwt` |
| Azure Storage | `azure-storage-key`, `signed-url` |
| ClickHouse Cloud | `clickhouse-cloud-key` |
| CockroachDB Cloud | `cockroachdb-key` |
| Confluent Cloud | `confluent-api-secret` |
| Convex | `convex-deploy-key` |
| Databento | `databento-key` |
| Databricks | `databricks-token` |
| DataStax Astra DB | `astra-db-token` |
| dbt Cloud | `dbt-token` |
| Elastic Cloud | `elastic-cloud-key` |
| InfluxDB | `influxdb3-token` |
| MongoDB Atlas | `mongodb-atlas-secret` |
| Neon | `neon-api-key` |
| PlanetScale | `planetscale-token` |
| Prefect | `prefect-api-key` |
| Tinybird | `tinybird-token` |
| Turso | `jwt` |
| Upstash | `upstash-blob-token`, `upstash-box-key`, `upstash-qstash-token`, `qstash-signing-key` |

### Code, builds and secrets

| Service | Rules |
|---|---|
| 1Password | `1password-secret-key`, `1password-service-account-token` |
| Argo CD | `jwt` |
| Azure DevOps | `azure-devops-token` |
| Bitbucket | `bitbucket-token` |
| Bitrise | `bitrise-token` |
| Buildkite | `buildkite-token` |
| CircleCI | `circleci-token` |
| Clojars | `clojars-token` |
| Cloudsmith | `cloudsmith-token` |
| ConfigCat | `configcat-sdk-key` |
| crates.io | `crates-io-token` |
| Depot | `depot-token` |
| DevCycle | `devcycle-key` |
| Devin | `devin-token` |
| Docker Hub | `docker-access-token` |
| Doppler | `doppler-token` |
| Flagsmith | `flagsmith-server-key` |
| Gitea and Forgejo | `gitea-oauth-secret` |
| GitHub | `github-token`, `github-fine-grained-token`, `github-app-token` |
| GitLab | `gitlab-token`, `gitlab-incoming-email-token` |
| Guardsquare AppSweep | `guardsquare-appsweep-key` |
| Harness | `harness-api-key` |
| HashiCorp Vault | `vault-token`, `vault-legacy-token` |
| Hex.pm | `hexpm-api-key` |
| Infisical | `infisical-service-token` |
| Infracost | `infracost-api-key` |
| JFrog Artifactory | `artifactory-token` |
| LaunchDarkly | `launchdarkly-key` |
| Mergify | `mergify-key` |
| npm | `npm-token` |
| NuGet | `nuget-api-key` |
| Octopus Deploy | `octopus-deploy-key` |
| Packagist | `packagist-token` |
| Percy | `percy-project-token` |
| Postman | `postman-api-key` |
| Pulumi | `pulumi-token` |
| PyPI | `pypi-token` |
| ReadMe | `readme-api-key` |
| Retool | `retool-workflow-key` |
| RubyGems | `rubygems-api-key` |
| SettleMint | `settlemint-token` |
| Skyhook | `skyhook-cluster-key`, `skyhook-agent-token` |
| Snyk | `snyk-token` |
| SonarQube | `sonar-token` |
| Sourcegraph | `sourcegraph-token` |
| Split (Harness FME) | `harness-api-key` |
| StackHawk | `stackhawk-api-key` |
| TeamCity | `teamcity-token` |
| Terraform Cloud | `terraform-cloud-token` |
| Trigger.dev | `trigger-dev-secret-key`, `trigger-dev-access-token` |
| Tuist | `tuist-token` |
| Unleash | `unleash-token` |
| WakaTime | `wakatime-key` |

### Kubernetes and networking

| Service | Rules |
|---|---|
| Defined Networking | `defined-networking-token` |
| Docker Swarm | `docker-swarm-key` |
| Headscale | `headscale-key` |
| K3s | `k3s-token` |
| Kong Konnect | `kong-konnect-token` |
| Kubernetes | `jwt` |
| NetBird | `netbird-token` |
| ngrok | `ngrok-access-token` |
| OpenShift | `openshift-token` |
| Portainer | `portainer-api-key` |
| Rancher | `rancher-token` |
| Tailscale | `tailscale-key` |
| Zuplo | `zuplo-key` |

### Monitoring

| Service | Rules |
|---|---|
| Axiom | `axiom-token` |
| Checkly | `checkly-api-key` |
| Coralogix | `coralogix-api-key` |
| Datadog | `datadog-access-token`, `datadog-app-key` |
| Dynatrace | `dynatrace-token` |
| FireHydrant | `firehydrant-bot-token` |
| FullStory | `fullstory-api-key` |
| Grafana | `grafana-token` |
| Honeycomb | `honeycomb-api-key` |
| incident.io | `incident-io-api-key` |
| Loggly | `secret-url` |
| Mezmo | `mezmo-access-key` |
| New Relic | `newrelic-key` |
| PagerDuty | `pagerduty-oauth-token` |
| Pydantic (Logfire, AI Gateway) | `pydantic-logfire-key` |
| Rootly | `rootly-api-key` |
| Sentry | `sentry-token` |

### Messaging

| Service | Rules |
|---|---|
| Agora | `agora-access-token` |
| Brevo | `brevo-api-key` |
| Courier | `courier-api-key` |
| Discord | `discord-bot-token`, `secret-url` |
| GC Notify | `gcnotify-api-key` |
| Google Chat | `secret-url` |
| Intercom | `intercom-access-token` |
| Knock | `knock-service-token` |
| Loops | `loops-api-key` |
| Mailchimp | `mailchimp-api-key` |
| MailerSend | `mailersend-api-token` |
| Mailgun | `mailgun-api-key` |
| Microsoft Teams | `secret-url` |
| ntfy | `ntfy-token` |
| Nylas | `nylas-api-key` |
| OneSignal | `onesignal-api-key` |
| PubNub | `pubnub-secret-key` |
| Resend | `resend-api-key`, `webhook-signing-secret` |
| SendGrid | `sendgrid-api-key` |
| Slack | `slack-token`, `secret-url` |
| Svix | `webhook-signing-secret` |
| Telegram | `telegram-bot-token` |
| Telnyx | `telnyx-api-key` |
| Twilio | `twilio-api-key` |

### Payments

| Service | Rules |
|---|---|
| Alchemy | `secret-url` |
| Asaas | `asaas-api-key` |
| Braintree | `braintree-access-token` |
| Checkout.com | `checkout-com-key`, `checkout-com-legacy-key` |
| Duffel | `duffel-token` |
| EasyPost | `easypost-api-key` |
| Flutterwave | `flutterwave-key` |
| GoCardless | `gocardless-access-token` |
| Heartland | `heartland-secret-key` |
| Highnote | `highnote-key` |
| Infura | `secret-url` |
| Lemon Squeezy | `jwt` |
| Mercado Pago | `mercadopago-access-token` |
| Mercury | `mercury-api-token` |
| Midtrans | `midtrans-key` |
| Mollie | `mollie-api-key` |
| Paddle | `paddle-api-key` |
| PayPal | `paypal-access-token` |
| Paystack | `stripe-key` |
| Plaid | `plaid-access-token` |
| Polar | `polar-token`, `polar-session-token` |
| Ramp | `ramp-api-secret` |
| Shippo | `shippo-api-token` |
| Shopify | `shopify-token`, `shopify-app-token`, `shopify-identity-token` |
| Square | `square-token` |
| Stripe | `stripe-key`, `stripe-client-secret`, `webhook-signing-secret` |
| Wave | `wave-api-key` |
| WooCommerce | `woocommerce-consumer-secret` |
| Xendit | `xendit-api-key` |

### Identity and security

| Service | Rules |
|---|---|
| age | `age-secret-key` |
| Aikido | `aikido-token` |
| Authress | `authress-access-key` |
| Clerk | `stripe-key`, `webhook-signing-secret` |
| Endor Labs | `endorlabs-token` |
| Nightfall | `nightfall-api-key` |
| Onfido | `onfido-api-token` |
| Ory | `ory-api-key` |
| Pangea | `pangea-token` |
| Persona | `persona-api-key` |
| Stytch | `stytch-secret` |
| Truffle Security | `trufflehog-key` |
| Unkey | `unkey-key` |
| WorkOS | `stripe-key` |

### Work tools

| Service | Rules |
|---|---|
| Airtable | `airtable-token` |
| Asana | `asana-token` |
| Atlassian (Jira, Confluence) | `atlassian-token` |
| Cal.com | `cal-api-key` |
| Calendly | `jwt` |
| Canva | `canva-token` |
| ClickUp | `clickup-token` |
| Dropbox | `dropbox-token` |
| Dub | `dub-api-key` |
| Figma | `figma-token` |
| Fleetbase | `fleetbase-secret-key` |
| Frame.io | `frameio-token` |
| GitBook | `gitbook-api-token` |
| HubSpot | `hubspot-token` |
| Karakeep | `karakeep-api-key` |
| Lightfield | `lightfield-key` |
| Linear | `linear-token` |
| Lob | `lob-api-key` |
| Make | `secret-url` |
| Mintlify | `mintlify-key` |
| Miro | `miro-token` |
| monday.com | `jwt` |
| n8n | `n8n-legacy-api-key` |
| Notion | `notion-token`, `notion-legacy-token` |
| Outline | `outline-api-key` |
| Plane | `plane-api-token` |
| Salesforce | `salesforce-access-token` |
| Tines | `secret-url` |
| Typeform | `typeform-token` |
| Vikunja | `vikunja-api-token` |
| Workato | `workato-token` |
| Zapier | `secret-url` |
| Zoho | `zoho-oauth-token` |

### Content, analytics and APIs

| Service | Rules |
|---|---|
| 42 | `intra42-client-secret` |
| Adafruit IO | `adafruit-io-key` |
| Adobe | `adobe-client-secret` |
| Alvin | `alvin-key` |
| BestTime | `besttime-private-key` |
| Cfx.re | `cfx-server-key` |
| Contentful | `contentful-token` |
| Flyn | `flyn-key` |
| Klaviyo | `klaviyo-api-key` |
| Lichess | `lichess-token` |
| Mapbox | `mapbox-secret-token` |
| MaxMind | `maxmind-license-key` |
| Meta (Facebook, Instagram, WhatsApp) | `facebook-access-token` |
| Pinboard.ai | `pinboard-ai-token` |
| Pinterest | `pinterest-access-token` |
| PostHog | `posthog-api-key`, `posthog-secret-key` |
| Riot Games | `riot-api-key` |
| Segment | `segment-token` |
| TikTok | `tiktok-token` |
| Toksta | `toksta-key` |
| Ubidots | `ubidots-token` |
| X (Twitter) | `x-bearer-token` |

## Known by name

These settings are tested as environment variables and in YAML and JSON. The [connector fields](#connector-fields) below are also covered by name.

| Service | Settings |
|---|---|
| Ably | `ABLY_API_KEY`, `ABLY_KEY` |
| Adyen | `ADYEN_API_KEY`, `ADYEN_HMAC_KEY` |
| AgentOps | `AGENTOPS_API_KEY` |
| AI71 | `AI71_API_KEY` |
| Airbyte | `AIRBYTE_CLOUD_CLIENT_SECRET`, `AIRBYTE_CLOUD_BEARER_TOKEN` |
| Algolia | `ALGOLIA_API_KEY` |
| Amadeus | `AMADEUS_CLIENT_SECRET` |
| Amplitude | `AMPLITUDE_SECRET_KEY` |
| Apideck | `APIDECK_API_KEY` |
| Apollo.io | `APOLLO_API_KEY` |
| AppSignal | `APPSIGNAL_PUSH_API_KEY` |
| Arize | `ARIZE_API_KEY`, `PHOENIX_API_KEY` |
| ASI:One | `ASI1_API_KEY` |
| AssemblyAI | `ASSEMBLYAI_API_KEY` |
| Atlassian Statuspage | `STATUSPAGE_API_KEY` |
| Attio | `ATTIO_API_TOKEN`, `ATTIO_API_KEY` |
| Auth0 | `AUTH0_CLIENT_SECRET`, `AUTH0_API_TOKEN`, `AUTH0_SECRET` |
| Authentik | `AUTHENTIK_TOKEN`, `AUTHENTIK_SECRET_KEY` |
| Better Auth | `BETTER_AUTH_SECRET` |
| Better Stack | `BETTERUPTIME_API_TOKEN`, `LOGTAIL_API_TOKEN` |
| BigCommerce | `BIGCOMMERCE_ACCESS_TOKEN`, `BIGCOMMERCE_STOREFRONT_TOKEN`, `X-Auth-Token` |
| Binance | `BINANCE_SECRET_KEY`, `BINANCE_API_KEY` |
| Bird (MessageBird) | `BIRD_API_KEY`, `MESSAGEBIRD_API_KEY` |
| Bitwarden | `BWS_ACCESS_TOKEN`, `BW_CLIENTSECRET`, `BW_SESSION` |
| Bland AI | `BLAND_API_KEY` |
| Box | `BOX_CLIENT_SECRET`, `BOX_PRIVATE_KEY_PASSPHRASE` |
| brapi | `BRAPI_TOKEN` |
| Brave Search | `BRAVE_API_KEY` |
| Brightcove | `BRIGHTCOVE_CLIENT_SECRET` |
| Browser Use | `BROWSER_USE_API_KEY` |
| BrowserStack | `BROWSERSTACK_ACCESS_KEY` |
| BugSnag | `BUGSNAG_AUTH_TOKEN` |
| bunny.net | `BUNNYNET_API_KEY`, `BUNNY_STORAGE_PASSWORD` |
| Cerebrium | `CEREBRIUM_API_KEY` |
| Chargebee | `CHARGEBEE_API_KEY` |
| Chronosphere | `CHRONOSPHERE_API_TOKEN` |
| Civo | `CIVO_TOKEN` |
| Clarifai | `CLARIFAI_PAT` |
| Clearbit | `CLEARBIT_API_KEY` |
| Clipdrop | `CLIPDROP_API_KEY` |
| Codacy | `CODACY_PROJECT_TOKEN`, `CODACY_API_TOKEN` |
| Code Climate | `CODECLIMATE_REPO_TOKEN` |
| Codecov | `CODECOV_TOKEN` |
| Coder | `CODER_SESSION_TOKEN` |
| Coinbase | `CDP_API_KEY_SECRET`, `CDP_WALLET_SECRET`, `COINBASE_API_SECRET` |
| CoinGecko | `COINGECKO_PRO_API_KEY` |
| Comet | `COMET_API_KEY`, [`OPIK_API_KEY`](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/opik/server.yaml#L19) |
| Cortex XSOAR | `DEMISTO_API_KEY` |
| Couchbase Capella | `CAPELLA_AUTHENTICATION_TOKEN` |
| Coze | `COZE_API_TOKEN` |
| Creem | `CREEM_API_KEY` |
| Cronitor | `CRONITOR_API_KEY`, `CRONITOR_PING_API_KEY` |
| CrowdStrike | `FALCON_CLIENT_SECRET`, `FALCON_ACCESS_TOKEN`, `FALCON_MAINTENANCE_TOKEN` |
| Customer.io | `CIO_API_KEY` |
| Cypress Cloud | `CYPRESS_RECORD_KEY` |
| Dagster | `DAGSTER_CLOUD_API_TOKEN`, `DAGSTER_AGENT_TOKEN` |
| Deepgram | `DEEPGRAM_API_KEY`, `DEEPGRAM_TOKEN` |
| Descope | `DESCOPE_MANAGEMENT_KEY`, `DESCOPE_AUTH_MANAGEMENT_KEY` |
| Dify | `DIFY_API_KEY` |
| Django | `SECRET_KEY`, `DJANGO_SECRET_KEY` |
| DNSimple | `DNSIMPLE_TOKEN` |
| DocuSign | `ds_client_secret`, `DOCUSIGN_SECRETKEY` |
| Drone CI | `DRONE_TOKEN`, `DRONE_RPC_SECRET`, `DRONE_DATABASE_SECRET` |
| DuploCloud | `DUPLO_TOKEN` |
| Dwolla | `DWOLLA_APP_SECRET` |
| eBay | `EBAY_CLIENT_SECRET` |
| Etherscan | `ETHERSCAN_API_KEY` |
| Etsy | `ETSY_SHARED_SECRET` |
| Eventbrite | `EVENTBRITE_PRIVATE_TOKEN` |
| Exa | `EXA_API_KEY` |
| Expo | `EXPO_TOKEN`, `EXPO_ACCESS_TOKEN` |
| Factory | `FACTORY_API_KEY` |
| fal.ai | `FAL_KEY`, `FAL_KEY_SECRET` |
| Fastly | `FASTLY_API_KEY`, `FASTLY_API_TOKEN` |
| Fish Audio | `FISH_API_KEY` |
| Fivetran | `FIVETRAN_APISECRET`, `FIVETRAN_APIKEY` |
| Forest Admin | `FOREST_ENV_SECRET`, `FOREST_AUTH_SECRET` |
| Freshdesk | `FRESHDESK_API_KEY` |
| Frontegg | `secret_key` |
| FusionAuth | `FUSIONAUTH_API_KEY`, `FA_API_KEY` |
| Galileo | `GALILEO_API_KEY` |
| Garage | `GARAGE_RPC_SECRET`, `GARAGE_ADMIN_TOKEN` |
| GitGuardian | `GITGUARDIAN_API_KEY` |
| Gladia | `GLADIA_API_KEY` |
| GoDaddy | `GODADDY_PAT`, `GODADDY_SECRET`, `GODADDY_API_SECRET` |
| GrowthBook | `SECRET_API_KEY` |
| HashiCorp Consul | `CONSUL_HTTP_TOKEN` |
| Hasura | `HASURA_GRAPHQL_ADMIN_SECRET`, `HASURA_GRAPHQL_ADMIN_SECRETS`, `HASURA_GRAPHQL_JWT_SECRET` |
| hCaptcha | `HCAPTCHA_SECRET` |
| Hetzner Cloud | `HCLOUD_TOKEN` |
| Honeybadger | `HONEYBADGER_API_KEY`, `HONEYBADGER_API_TOKEN` |
| Hookdeck | `HOOKDECK_API_KEY`, `HOOKDECK_WEBHOOK_SECRET` |
| Huawei Cloud | `HW_SECRET_KEY`, `HW_SECURITY_TOKEN` |
| Hume AI | `HUME_API_KEY`, `HUME_SECRET_KEY` |
| Hunter | `HUNTER_API_KEY` |
| Hyperbrowser | `HYPERBROWSER_API_KEY` |
| IBM Cloud | `IBMCLOUD_API_KEY`, `IC_API_KEY`, `COS_HMAC_SECRET_ACCESS_KEY` |
| Inngest | `INNGEST_SIGNING_KEY`, `INNGEST_EVENT_KEY` |
| Instantly | `INSTANTLY_API_KEY` |
| Ionic | `IONIC_TOKEN` |
| Iterative | `DATACHAIN_STUDIO_TOKEN` |
| iyzico | `IYZICO_SECRET_KEY`, `IYZICO_API_KEY` |
| Jamf | `JAMF_CLIENT_SECRET` |
| Jenkins | `JENKINS_API_TOKEN`, `JENKINS_SECRET` |
| Kagi | `KAGI_API_KEY` |
| Keycloak | `KEYCLOAK_CLIENT_SECRET`, `KC_BOOTSTRAP_ADMIN_PASSWORD`, `KC_DB_PASSWORD` |
| Kie AI | `KIE_API_KEY` |
| Kinde | `KINDE_CLIENT_SECRET` |
| Koyeb | `KOYEB_TOKEN` |
| Kraken | `KRAKEN_API_SECRET`, `KRAKEN_API_KEY` |
| Lago | `LAGO_API_KEY` |
| Lambda Cloud | `LAMBDA_API_KEY` |
| Laravel | `APP_KEY` |
| Letta | `LETTA_API_KEY` |
| LINE | `LINE_CHANNEL_SECRET`, `LINE_CHANNEL_ACCESS_TOKEN` |
| LinkedIn | `LINKEDIN_CLIENT_SECRET` |
| Linkup | `LINKUP_API_KEY` |
| Linode | `LINODE_TOKEN`, `LINODE_OBJ_SECRET_KEY` |
| Liveblocks | `LIVEBLOCKS_SECRET_KEY` |
| LiveKit | `LIVEKIT_API_SECRET` |
| Localstack | `LOCALSTACK_AUTH_TOKEN` |
| Logz.io | `LOGZIO_TOKEN` |
| Mailchimp Transactional (Mandrill) | `MANDRILL_API_KEY`, `MANDRILL_WEBHOOK_KEY` |
| Mailjet | `MJ_APIKEY_PRIVATE`, `MJ_CONTENT_TOKEN`, `MAILJET_SECRET_KEY` |
| Meilisearch | `MEILI_MASTER_KEY` |
| Meraki | `MERAKI_DASHBOARD_API_KEY` |
| Metabase | `METABASE_API_KEY` |
| Mistral AI | `MISTRAL_API_KEY` |
| Mixpanel | `MIXPANEL_SERVICE_ACCOUNT_SECRET`, `api_secret` |
| Modal | `MODAL_TOKEN_SECRET`, `MODAL_PROXY_TOKEN_SECRET`, `MODAL_PROXY_TOKEN` |
| Modelscope | `MODELSCOPE_API_TOKEN` |
| MotherDuck | `motherduck_token` |
| Murf AI | `MURF_API_KEY` |
| Mux | `MUX_TOKEN_SECRET` |
| Namecheap | `NAMECHEAP_API_KEY` |
| Naver Cloud | `NCLOUD_ACCESS_KEY`, `NCLOUD_SECRET_KEY` |
| Neo4j Aura | `NEO4J_AURA_CLIENT_SECRET` |
| Novu | `NOVU_SECRET_KEY` |
| NS1 | `NS1_APIKEY` |
| Nx Cloud | `NX_CLOUD_ACCESS_TOKEN`, `NX_CLOUD_ENCRYPTION_KEY`, `nxCloudAccessToken` |
| Obsidian | `OBSIDIAN_API_KEY` |
| Odoo | `ODOO_API_KEY` |
| Okta | `OKTA_API_TOKEN`, `OKTA_CLIENT_TOKEN` |
| Ollama | `OLLAMA_API_KEY` |
| Omise (Opn Payments) | `OMISE_SECRET_KEY` |
| Open VSX | `OVSX_PAT` |
| OpenClaw | `OPENCLAW_GATEWAY_TOKEN` |
| OpenWeather | `OPENWEATHER_API_KEY` |
| Opsgenie | `OPSGENIE_API_KEY` |
| OVHcloud | `OVH_APPLICATION_SECRET`, `OVH_CONSUMER_KEY`, `OVH_ACCESS_TOKEN` |
| packagecloud | `PACKAGECLOUD_TOKEN` |
| Pagar.me | `PAGARME_SECRET_KEY` |
| Parallel | `PARALLEL_API_KEY` |
| Paymob | `PAYMOB_SECRET_KEY`, `PAYMOB_API_KEY` |
| Pingdom | `PINGDOM_API_TOKEN` |
| PingIdentity | `PINGONE_CLIENT_SECRET` |
| Pipedrive | `PIPEDRIVE_CLIENT_SECRET`, `PIPEDRIVE_API_TOKEN` |
| Plivo | `PLIVO_AUTH_TOKEN` |
| PolyAPI | `POLY_API_KEY` |
| Portkey | `PORTKEY_API_KEY` |
| Postmark | `POSTMARK_API_KEY`, `POSTMARK_SERVER_TOKEN` |
| Prisma | `PRISMA_SERVICE_TOKEN` |
| Proxmox | `PM_API_TOKEN_SECRET`, `PROXMOX_VE_API_TOKEN`, `PROXMOX_VE_PASSWORD` |
| Pushbullet | `PUSHBULLET_ACCESS_TOKEN` |
| Pusher | `PUSHER_APP_SECRET`, `PUSHER_SECRET` |
| Quay | `DATABASE_SECRET_KEY`, `SECRET_KEY` |
| QuickBooks | `QUICKBOOKS_CLIENT_SECRET`, `QUICKBOOKS_REFRESH_TOKEN` |
| Railway | `RAILWAY_TOKEN`, `RAILWAY_API_TOKEN` |
| RapidAPI | `RAPIDAPI_KEY` |
| Raygun | `RAYGUN_PAT_TOKEN` |
| Razorpay | `RAZORPAY_KEY_SECRET` |
| Recurly | `RECURLY_API_KEY` |
| Reddit | `REDDIT_CLIENT_SECRET`, `praw_password` |
| Redis Cloud | `REDISCLOUD_SECRET_KEY`, `REDISCLOUD_ACCESS_KEY` |
| Redpanda | `REDPANDA_CLIENT_SECRET`, `RPK_CLOUD_CLIENT_SECRET`, `RPK_PASS` |
| RevenueCat | `REVENUECAT_SECRET_API_KEY`, `REVENUECAT_API_KEY`, `RC_SECRET_API_KEY` |
| Rollbar | `ROLLBAR_API_KEY`, `ROLLBAR_PROJECT_API_KEY`, `ROLLBAR_TOKEN` |
| Ruby on Rails | `RAILS_MASTER_KEY` |
| SaladCloud | `SALAD_API_KEY` |
| SambaNova | `SAMBANOVA_API_KEY` |
| Sanity | `SANITY_AUTH_TOKEN`, `SANITY_API_READ_TOKEN` |
| Sauce Labs | `SAUCE_ACCESS_KEY` |
| Scaleway | `SCW_SECRET_KEY`, `SCW_TOKEN`, `SCALEWAY_TOKEN` |
| Scalr | `SCALR_TOKEN` |
| ScraperAPI | `SCRAPERAPI_KEY` |
| Semaphore | `SEMAPHORE_API_TOKEN`, `SEMAPHORE_REGISTRY_PASSWORD` |
| Semgrep | `SEMGREP_APP_TOKEN` |
| SerpApi | `SERPAPI_KEY`, `SERPAPI_API_KEY` |
| ServiceNow | `SERVICENOW_PASSWORD`, `SERVICENOW_CLIENT_SECRET` |
| Shodan | `SHODAN_API_KEY` |
| SigNoz | `SIGNOZ_INGESTION_KEY`, `SIGNOZ_API_KEY`, `signoz-ingestion-key` |
| Sindri | `SINDRI_API_KEY` |
| SingleStore | `SINGLESTOREDB_API_KEY` |
| Snowflake | `SNOWFLAKE_PASSWORD`, `SNOWFLAKE_TOKEN`, `SNOWFLAKE_PRIVATE_KEY_RAW` |
| Socket | `SOCKET_SECURITY_API_KEY`, `SOCKET_API_TOKEN` |
| Sonatype Nexus | `NEXUS_TOKEN`, `NEXUS_PASSWORD`, `SONATYPE_GUIDE_TOKEN` |
| Spacelift | `SPACELIFT_API_KEY_SECRET`, `SPACELIFT_API_TOKEN` |
| SparkPost | `SPARKPOST_API_KEY` |
| Speechmatics | `SPEECHMATICS_API_KEY` |
| Splunk | `SPLUNK_HEC_TOKEN`, `SPLUNK_PASSWORD`, `SPLUNK_AUTH_TOKEN` |
| Spotify | `SPOTIFY_CLIENT_SECRET`, `SPOTIPY_CLIENT_SECRET` |
| SSLMate | `SSLMATE_API_KEY` |
| Statsig | `STATSIG_SERVER_SECRET_KEY`, `STATSIG-API-KEY` |
| Storyblok | `STORYBLOK_OAUTH_TOKEN` |
| Stream | `STREAM_API_SECRET` |
| Sumo Logic | `SUMOLOGIC_ACCESSKEY`, `SUMOLOGIC_INSTALLATION_TOKEN` |
| SumUp | `SUMUP_API_KEY` |
| Supermemory | `SUPERMEMORY_API_KEY` |
| SurrealDB | `SURREAL_PASS` |
| Tableau | `TABLEAU_TOKEN_SECRET` |
| Tavus | `TAVUS_API_KEY` |
| Teleport | `TELEPORT_BOT_TOKEN` |
| Tenable | `TIO_SECRET_KEY`, `TIO_ACCESS_KEY` |
| Thunderstore | `TCLI_AUTH_TOKEN` |
| Tiger Data (Timescale) | `TIGER_SECRET_KEY` |
| TomTom | `TOMTOM_API_KEY` |
| Traceloop | `TRACELOOP_API_KEY` |
| Travis CI | `TRAVIS_TOKEN` |
| Trello | `TRELLO_TOKEN`, `TRELLO_API_SECRET` |
| turbopuffer | `TURBOPUFFER_API_KEY` |
| Twitch | `TWITCH_CLIENT_SECRET` |
| Typesense | `TYPESENSE_API_KEY` |
| Unstructured | `UNSTRUCTURED_API_KEY` |
| UptimeRobot | `UPTIMEROBOT_API_KEY` |
| Vapi | `VAPI_API_KEY` |
| Vast.ai | `VAST_API_KEY` |
| VirusTotal | `VTCLI_APIKEY` |
| Volcengine (ByteDance) | `VOLCENGINE_SECRET_KEY`, `ARK_API_KEY` |
| Vonage | `VONAGE_API_SECRET` |
| Vultr | `VULTR_API_KEY` |
| Wasabi | `AWS_SECRET_ACCESS_KEY` |
| Weatherstack | `WEATHERSTACK_API_KEY` |
| Weaviate Cloud | `WEAVIATE_API_KEY` |
| Webex | `WEBEX_ACCESS_TOKEN` |
| Webflow | `WEBFLOW_TOKEN` |
| WireGuard | `PrivateKey`, `PresharedKey`, `WG_PRIVATE_KEY` |
| Wise | `WISE_API_TOKEN` |
| Wiz | `WIZ_AUTH_CLIENT_SECRET` |
| WordPress | `AUTH_KEY`, `DB_PASSWORD` |
| Xata | `XATA_API_KEY` |
| Xero | `XERO_CLIENT_SECRET`, `XERO_CLIENT_BEARER_TOKEN` |
| Yelp | `YELP_API_KEY` |
| YooKassa | `YOOKASSA_SECRET_KEY` |
| Yousign | `YOUSIGN_API_KEY` |
| Z.ai (Zhipu) | `ZAI_API_KEY`, `Z_AI_API_KEY`, `ZHIPUAI_API_KEY` |
| ZegoCloud | `ZEGO_SERVER_SECRET` |
| Zendesk | `ZENDESK_API_TOKEN`, `ZENDESK_OAUTH_TOKEN`, `ZENDESK_PASSWORD` |
| ZeroTier | `ZEROTIER_CENTRAL_TOKEN` |
| Zoom | `ZOOM_CLIENT_SECRET` |

### Connector fields

The **Connector** link shows the field we test, pinned to the code or schema that uses it. Dots indicate nesting. Docker MCP entries use the environment variable passed to the server.

The **Provider** link goes to the service's documentation, code or examples.

- **Same name** means the provider also uses that spelling for the credential, for example in an SDK, request parameter or environment variable.
- **Credential** means the provider documents the credential. The field name comes from the connector. For example, 100ms documents a management token and Airbyte calls its field `management_token`.

**Only the listed field is tested.** A key in another field such as `username` can stay visible. Some examples cover older APIs.

Tests use synthetic hex strings, mixed letters and digits, and UUIDs in JSON text and parsed objects. They check that nearby metadata stays readable. Environment variables also run through shell assignments and Kubernetes manifests. [Readable values in ambiguous fields](docs/limits.md) such as `secret` can stay visible. The tests run offline and do not establish that a bare token will be recognized.

| Service | Field | Connector | Provider |
|---|---|---|---|
| 100ms | `management_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-100ms/manifest.yaml#L443-L456) | [Credential](https://www.100ms.live/docs/get-started/v2/get-started/security-and-tokens) |
| 7shifts | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-7shifts/manifest.yaml#L696-L703) | [Same name](https://developers.7shifts.com/reference/oauthtoken) |
| Abstract API | `$auth.email_validation_api_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/abstract/abstract.app.mjs#L32) | [Credential](https://www.abstractapi.com/guides/api-glossary/api-access) |
| Action Network | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ActionNetworkApi.credentials.ts#L19) | [Credential](https://help.actionnetwork.org/hc/en-us/articles/203853205-Does-the-Action-Network-have-an-API-and-how-do-I-access-it) |
| ActiveCampaign | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ActiveCampaignApi.credentials.ts#L24) | [Credential](https://developers.activecampaign.com/reference/authentication) |
| Acuity Scheduling | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/AcuitySchedulingApi.credentials.ts#L19) | [Same name](https://developers.acuityscheduling.com/reference/quick-start) |
| Acumbamail | `$auth.auth_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/acumbamail/acumbamail.app.mjs#L38) | [Credential](https://en.soporte.acumbamail.com/article/327-consult-api-documentation) |
| Adalo | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/AdaloApi.credentials.ts#L13) | [Credential](https://help.adalo.com/integrations/the-adalo-api) |
| Adjust | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-adjust/source_adjust/manifest.yaml#L77-L78) | [Credential](https://dev.adjust.com/en/api/rs-api/authentication) |
| Affinity | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/AffinityApi.credentials.ts#L13) | [Credential](https://api-docs.affinity.co/) |
| Agile CRM | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/AgileCrmApi.credentials.ts#L20) | [Credential](https://www.agilecrm.com/createform-integration) |
| Aha! | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-aha/manifest.yaml#L2334-L2337) | [Credential](https://www.aha.io/api/v3) |
| Aircall | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-aircall/manifest.yaml#L1148-L1155) | [Same name](https://developers.aircall.io/) |
| AirOps | `$auth.workspace_api_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/airops/airops.app.mjs#L9) | [Credential](https://docs.airops.com/api-reference) |
| Airtop | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/AirtopApi.credentials.ts#L20) | [Same name](https://docs.airtop.ai/guides/getting-started/quick-start) |
| Akeneo | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-akeneo/manifest.yaml#L480-L484) | [Same name](https://api.akeneo.com/api-reference.html) |
| AlienVault OTX | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/AlienVaultApi.credentials.ts#L27) | [Credential](https://otx.alienvault.com/api) |
| Alpaca | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-alpaca-broker-api/manifest.yaml#L346-L354) | [Credential](https://docs.alpaca.markets/us/docs/authentication) |
| Alpha Vantage | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-alpha-vantage/manifest.yaml#L301-L305) | [Credential](https://www.alphavantage.co/support/) |
| APITemplate.io | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ApiTemplateIoApi.credentials.ts#L18) | [Credential](https://apitemplate.io/docs/getting-started/get-api-key/) |
| Appfigures | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-appfigures/manifest.yaml#L458-L461) | [Credential](https://docs.appfigures.com/) |
| AppFollow | `api_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-appfollow/manifest.yaml#L176-L180) | [Credential](https://docs.api.appfollow.io/reference/authorization) |
| AppsFlyer | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-appsflyer/source_appsflyer/spec.json#L14-L17) | [Credential](https://support.appsflyer.com/marketers/docs/bulletin-api-token-changes) |
| Apptivo | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-apptivo/manifest.yaml#L228-L236) | [Credential](https://www.apptivo.com/developer-api/getting-started/) |
| Ashby | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ashby/manifest.yaml#L4010-L4017) | [Credential](https://developers.ashbyhq.com/reference/authentication) |
| Atlan | `ATLAN_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/atlan/server.yaml#L22) | [Same name](https://developer.atlan.com/getting-started/python-sdk/) |
| Audiense Insights | `AUDIENSE_CLIENT_SECRET` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/audiense-insights/server.yaml#L19) | [Same name](https://github.com/AudienseCo/mcp-audiense-insights) |
| Autopilot | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/AutopilotApi.credentials.ts#L13) | [Credential](https://developers.autopilothq.com/getting-started/) |
| aviationstack | `access_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-aviationstack/manifest.yaml#L350-L358) | [Same name](https://aviationstack.com/api-glossary) |
| Avni | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-avni/manifest.yaml#L687-L690) | [Credential](https://avni.readme.io/docs/users-and-catchments) |
| Awin | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-awin-advertiser/manifest.yaml#L360-L367) | [Credential](https://help.awin.com/apis/apidocs/api-authentication) |
| Ayrshare | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ayrshare/manifest.yaml#L1062-L1066) | [Credential](https://app.ayrshare.com/docs/apis/overview) |
| Babelforce | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-babelforce/manifest.yaml#L454-L458) | [Credential](https://help.babelforce.com/hc/en-us/articles/17572864895378-babelforce-API-documentation-our-developer-hub) |
| BambooHR | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/BambooHrApi.credentials.ts#L19) | [Credential](https://documentation.bamboohr.com/docs/getting-started) |
| Bannerbear | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/BannerbearApi.credentials.ts#L13) | [Credential](https://developers.bannerbear.com/v2/) |
| Basecamp | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-basecamp/manifest.yaml#L267-L270) | [Same name](https://github.com/basecamp/api/blob/master/sections/authentication.md) |
| Baserow | `token` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/BaserowTokenApi.credentials.ts#L24) | [Credential](https://baserow.io/user-docs/personal-api-tokens) |
| Beagle Security | `BEAGLE_SECURITY_API_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/beagle-security/server.yaml#L20) | [Credential](https://beaglesecurity.com/developer/apidoc/v2) |
| Beamer | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-beamer/manifest.yaml#L95-L99) | [Credential](https://www.getbeamer.com/blog/beamer-and-zapier) |
| Beeminder | `authToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/BeeminderApi.credentials.ts#L18) | [Credential](https://api.beeminder.com/) |
| BigMailer | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-bigmailer/manifest.yaml#L473-L481) | [Credential](https://docs.bigmailer.io/docs/getting-started-api) |
| Bitly | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/BitlyApi.credentials.ts#L13) | [Credential](https://support.bitly.com/hc/en-us/articles/230647907-How-do-I-generate-an-OAuth-access-token-for-the-Bitly-API) |
| BitMEX | `$auth.api_secret` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/bitmex/bitmex.app.mjs#L88) | [Credential](https://docs.bitmex.com/api-explorer/api-key-get.html) |
| Bitrefill | `BITREFILL_API_SECRET` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/bitrefill/server.yaml#L20) | [Same name](https://docs.bitrefill.com/docs/api-overview) |
| BlazeMeter | `$auth.api_secret` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/blazemeter/blazemeter.app.mjs#L71) | [Credential](https://help.blazemeter.com/docs/guide/api-authorization.html) |
| BlueTally | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-bluetally/manifest.yaml#L126-L135) | [Credential](https://developer.bluetally.com/reference/getting-started-with-your-api) |
| BoldSign | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-boldsign/manifest.yaml#L418-L426) | [Same name](https://developers.boldsign.com/authentication/api-key/) |
| Brandfetch | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/BrandfetchApi.credentials.ts#L18) | [Credential](https://docs.brandfetch.com/concepts/authentication) |
| Braze | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-braze/manifest.yaml#L741-L745) | [Credential](https://www.braze.com/docs/api/basics?redirected=true) |
| Breezy HR | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-breezy-hr/manifest.yaml#L251-L258) | [Credential](https://developer.breezy.hr/reference/authorization) |
| Brex | `user_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-brex/manifest.yaml#L265-L272) | [Credential](https://developer.brex.com/guides/authentication) |
| Bright Data | `BRIGHTDATA_API_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/brightdata/server.yaml#L28) | [Same name](https://docs.brightdata.com/api-reference/authentication) |
| Bubble | `apiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/BubbleApi.credentials.ts#L13) | [Credential](https://manual.bubble.io/core-resources/api/the-bubble-api/the-data-api/authentication) |
| Buzzsprout | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-buzzsprout/manifest.yaml#L139-L143) | [Credential](https://www.buzzsprout.com/help/266-where-can-i-find-my-api-token) |
| Bybit | `$auth.secret_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/bybit/bybit.app.mjs#L340) | [Credential](https://bybit-exchange.github.io/docs/v3/intro) |
| CallRail | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-callrail/manifest.yaml#L267-L270) | [Credential](https://support.callrail.com/hc/en-us/articles/5711821845389-CallRail-s-API) |
| Campayn | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-campayn/manifest.yaml#L177-L184) | [Credential](https://github.com/nebojsac/Campayn-API) |
| Canny | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-canny/manifest.yaml#L410-L418) | [Credential](https://developers.canny.io/api-reference) |
| Capsule CRM | `bearer_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-capsule-crm/manifest.yaml#L625-L634) | [Credential](https://developer.capsulecrm.com/v2/overview/authentication) |
| Carbon Black | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/CarbonBlackApi.credentials.ts#L28) | [Credential](https://developer.carbonblack.com/reference/enterprise-response/authentication/) |
| Care Quality Commission | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-care-quality-commission/manifest.yaml#L238-L246) | [Credential](https://api-portal.service.cqc.org.uk/product) |
| Castmagic | `$auth.secret_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/castmagic/castmagic.app.mjs#L21) | [Credential](https://docs.castmagic.io/endpoints/transcripts) |
| Castor EDC | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-castor-edc/manifest.yaml#L1015-L1020) | [Credential](https://helpdesk.castoredc.com/hc/en-us/articles/27223728097053-Does-Castor-EDC-CDMS-have-an-API) |
| CData Connect Cloud | `CDATA_PAT` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/cdata-connectcloud/server.yaml#L19) | [Same name](https://github.com/CDataSoftware/connect-ai-command-center/blob/main/.env.local.template) |
| Chameleon | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-chameleon/manifest.yaml#L551-L556) | [Credential](https://www.chameleon.io/blog/chameleon-api-101) |
| Chargify | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-chargify/manifest.yaml#L216-L221) | [Credential](https://docs.maxio.com/getting-started/quick-start-guides/subscription-management/collect-payment-methods-in-your-app-with-maxiojs) |
| CharmHealth | `CHARMHEALTH_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/charmhealth-mcp-server/server.yaml#L22) | [Same name](https://github.com/CharmHealth/charm-mcp-server) |
| ChartMogul | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-chartmogul/manifest.yaml#L931-L938) | [Credential](https://help.chartmogul.com/article/95-creating-and-managing-api-keys) |
| ChatBot | `$auth.developer_access_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/chatbot/chatbot.app.mjs#L9) | [Credential](https://www.chatbot.com/docs/) |
| Chift | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-chift/manifest.yaml#L223-L227) | [Credential](https://docs.chift.eu/home/authentication) |
| Chroma | `CHROMA_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/chroma/server.yaml#L18) | [Same name](https://docs.trychroma.com/docs/run-chroma/clients?lang=python) |
| Churnkey | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-churnkey/manifest.yaml#L78-L82) | [Credential](https://docs.churnkey.co/data-integrations/data-api/) |
| Cin7 | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-cin7/manifest.yaml#L901-L906) | [Credential](https://help.core.cin7.com/hc/en-us/articles/9034605212175-Zapier-Integration) |
| Cisco Secure Endpoint | `clientSecret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/CiscoSecureEndpointApi.credentials.ts#L60) | [Credential](https://developer.cisco.com/docs/secure-endpoint/authentication/) |
| Cisco Umbrella | `secret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/CiscoUmbrellaApi.credentials.ts#L46) | [Credential](https://developer.cisco.com/docs/cloud-security/umbrella-api-authentication/) |
| Claris FileMaker | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/FileMaker.credentials.ts#L31) | [Credential](https://help.claris.com/en/admin-api-guide/content/authentication-server.html) |
| ClickFunnels | `$auth.api_access_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/clickfunnels/clickfunnels.app.mjs#L132) | [Credential](https://developers.myclickfunnels.com/docs/getting-started) |
| Clockify | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ClockifyApi.credentials.ts#L18) | [Credential](https://clockify.me/help/troubleshooting/general-api-troubleshooting/where-to-generate-api-key-for-account) |
| Clockodo | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-clockodo/manifest.yaml#L626-L634) | [Credential](https://docs.clockodo.com/) |
| Close | `CLOSE_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/close/server.yaml#L22) | [Credential](https://developer.close.com/api/overview/api-key-authentication) |
| Cloudbeds | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-cloudbeds/manifest.yaml#L261-L264) | [Same name](https://developers.cloudbeds.com/reference/tech-specs) |
| Coassemble | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-coassemble/manifest.yaml#L134-L142) | [Credential](https://developers.coassemble.com/quickstart) |
| Cockpit CMS | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/CockpitApi.credentials.ts#L20) | [Credential](https://getcockpit.com/documentation/core/api/authentication) |
| Coda | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/CodaApi.credentials.ts#L13) | [Credential](https://help.coda.io/hc/en-us/articles/44722661982989-Connect-to-the-Coda-MCP) |
| Codefresh | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-codefresh/manifest.yaml#L445-L450) | [Credential](https://codefresh.io/docs/docs/integrations/codefresh-api) |
| CoinAPI | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-coin-api/manifest.yaml#L586-L589) | [Credential](https://www.coinapi.io/tutorials/how-to-create-you-api-key) |
| CoinMarketCap | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-coinmarketcap/manifest.yaml#L801-L804) | [Credential](https://coinmarketcap.com/api/documentation/guides/authentication) |
| CommCare | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-commcare/source_commcare/spec.yaml#L11-L16) | [Credential](https://dimagi.atlassian.net/wiki/spaces/commcarepublic/pages/2279637003/CommCare%2BAPI%2BOverview) |
| commercetools | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-commercetools/source_commercetools/manifest.yaml#L162-L165) | [Same name](https://docs.commercetools.com/api/authorization) |
| Commission Junction (CJ Affiliate) | `personal_access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-commission-junction/manifest.yaml#L359-L368) | [Credential](https://developers.cj.com/account/personal-access-tokens) |
| Concord | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-concord/manifest.yaml#L302-L307) | [Credential](https://api.doc.concordnow.com/) |
| Context7 | `CONTEXT7_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/context7/server.yaml#L23) | [Same name](https://context7.com/docs/api-guide) |
| ConvertAPI | `apiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ConvertApi.credentials.ts#L27) | [Credential](https://www.convertapi.com/docs/authentication) |
| Copper | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/CopperApi.credentials.ts#L18) | [Credential](https://www.developer.copper.com/introduction/authentication.html) |
| Countercyclical | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-countercyclical/manifest.yaml#L100-L104) | [Credential](https://docs.countercyclical.io/developers/authentication) |
| CrateDB | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/CrateDb.credentials.ts#L31) | [Same name](https://docs.cratedb.com/projects/python/en/latest/connect.html) |
| Criteo | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-criteo-marketing/manifest.yaml#L445-L450) | [Same name](https://developers.criteo.com/criteo-apis/docs/oauth-app-client-credentials) |
| CSVBox | `$auth.secret_api_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/csvbox/csvbox.app.mjs#L27) | [Credential](https://help.csvbox.io/account/api-keys) |
| Currents | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/CurrentsApi.credentials.ts#L18) | [Credential](https://docs.currents.dev/api/get-started/authentication) |
| Customerly | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-customerly/manifest.yaml#L469-L473) | [Credential](https://docs.customerly.io/en/articles/15223-how-to-obtain-your-api-access-token-in-customerly) |
| Cylera | `CYLERA_PASSWORD` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/cylera-mcp-server/server.yaml#L26) | [Same name](https://github.com/Cylera/cylera-mcp-server) |
| Dappier | `DAPPIER_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/dappier/server.yaml#L19) | [Same name](https://github.com/dappierai/dappier-mcp) |
| Dart AI | `DART_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/dart/server.yaml#L19) | [Same name](https://github.com/its-dart/dart-mcp-server) |
| DataForSEO | `$auth.api_password` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/dataforseo/dataforseo.app.mjs#L202) | [Credential](https://dataforseo.com/help-center/account-and-api-key-security) |
| Datascope | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-datascope/manifest.yaml#L705-L708) | [Credential](https://help.mydatascope.com/en/articles/9628405-datascope-api) |
| Decodo | `$auth.web_scraping_api_password` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/decodo/decodo.app.mjs#L16) | [Credential](https://help.decodo.com/docs/google-adk) |
| DeepL | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/DeepLApi.credentials.ts#L18) | [Credential](https://support.deepl.com/hc/en-us/articles/360020695820-API-key-for-DeepL-API) |
| deepset | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/destination-deepset/destination_deepset/spec.json#L12-L16) | [Same name](https://docs.cloud.deepset.ai/docs/tutorial-uploading-files-with-python-methods) |
| Demio | `apiSecret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/DemioApi.credentials.ts#L20) | [Credential](https://help.demio.com/en/articles/3527489-zapier-setup) |
| Deputy | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-deputy/manifest.yaml#L335-L339) | [Credential](https://developer.deputy.com/docs/getting-started-with-the-deputy-api) |
| DevHub CMS | `DEVHUB_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/devhub-cms/server.yaml#L19) | [Same name](https://github.com/devhub/devhub-cms-mcp) |
| DevRev | `$auth.personal_access_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/devrev/devrev.app.mjs#L178) | [Credential](https://developer.devrev.ai/about/authentication) |
| DFIR-IRIS | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/DfirIrisApi.credentials.ts#L36) | [Credential](https://docs.dfir-iris.org/latest/_static/iris_api_reference_v2.1.0.html) |
| DHL | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/DhlApi.credentials.ts#L13) | [Credential](https://support-developer.dhl.com/support/solutions/articles/47001224413-how-to-add-my-api-key-on-postman-to-test-the-shipment-tracking-unified-api-) |
| DingConnect | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ding-connect/manifest.yaml#L332-L341) | [Same name](https://www.dingconnect.com/api/description) |
| Discogs | `$auth.personal_access_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/discogs/discogs.app.mjs#L65) | [Credential](https://support.discogs.com/hc/en-us/articles/360007423833-How-Do-I-Change-My-Account-Settings) |
| Discourse | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/DiscourseApi.credentials.ts#L26) | [Credential](https://docs.discourse.org/) |
| Disqus | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/DisqusApi.credentials.ts#L13) | [Credential](https://disqus.com/api/docs/auth/) |
| Dixa | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-dixa/manifest.yaml#L379-L382) | [Credential](https://docs.dixa.io/docs/tutorial-create-an-api-token) |
| DocuSeal | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-docuseal/manifest.yaml#L204-L211) | [Credential](https://www.docuseal.com/signing-api) |
| Dodo Payments | `DODO_PAYMENTS_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/dodo-payments/server.yaml#L22) | [Same name](https://docs.dodopayments.com/api-reference/introduction) |
| Dolibarr | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-dolibarr/manifest.yaml#L791-L795) | [Same name](https://wiki.dolibarr.org/index.php/Module_Web_Services_API_REST_%28developer%29) |
| Dremio | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-dremio/manifest.yaml#L126-L129) | [Credential](https://docs.dremio.com/dremio-cloud/security/authentication/personal-access-token/) |
| Drift | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/DriftApi.credentials.ts#L13) | [Same name](https://devdocs.drift.com/docs/authentication-and-scopes) |
| Drip | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-drip/manifest.yaml#L482-L488) | [Same name](https://developer.drip.com/?javascript=) |
| Dropcontact | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/DropcontactApi.credentials.ts#L18) | [Same name](https://developer.dropcontact.com/en/authentication/) |
| Dust | `bearer_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-dust/manifest.yaml#L909-L914) | [Credential](https://docs.dust.tt/docs/user-documentation/admins/api-keys) |
| Easypromos | `bearer_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-easypromos/manifest.yaml#L300-L305) | [Credential](https://soporte.easypromosapp.com/hc/en-us/articles/115002592906-Getting-started-with-the-Easypromos-REST-API) |
| e-conomic | `app_secret_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-e-conomic/manifest.yaml#L1306-L1314) | [Credential](https://www.e-conomic.com/developer/connect) |
| Ecwid | `$auth.client_secret` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/ecwid/ecwid.app.mjs#L8) | [Credential](https://docs.ecwid.com/get-started/api-glossary) |
| EduBase | `EDUBASE_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/edubase/server.yaml#L19) | [Credential](https://developer.edubase.net/api/authentication/) |
| E-Goi | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/EgoiApi.credentials.ts#L16) | [Credential](https://helpdesk.e-goi.com/511369-Using-E-gois-API) |
| Elastic Email | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-elasticemail/manifest.yaml#L373-L377) | [Credential](https://docs.elasticemail.com/knowledge-base/api-and-smtp/send-emails-via-api) |
| EmailOctopus | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-emailoctopus/manifest.yaml#L418-L425) | [Same name](https://emailoctopus.com/api-documentation/v1/lists/create) |
| Emelia | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/EmeliaApi.credentials.ts#L13) | [Credential](https://docs.emelia.io/docs/authentication) |
| Employment Hero | `refresh_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-employment-hero/manifest.yaml#L642-L651) | [Same name](https://developer.employmenthero.com/api-references/authentication) |
| Encharge | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-encharge/manifest.yaml#L235-L241) | [Credential](https://docs.encharge.io/transactional-email-api/technical-overview) |
| Encodian | `$auth.encodian_flowr_api_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/encodian/encodian.app.mjs#L49) | [Credential](https://support.encodian.com/hc/en-gb/articles/360034587474-Get-an-API-Key-30-Day-Trial-Subscription) |
| ERPNext | `apiSecret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ERPNextApi.credentials.ts#L25) | [Credential](https://docs.frappe.io/framework/user/en/api/rest) |
| Eventee | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-eventee/manifest.yaml#L233-L241) | [Credential](https://help.eventee.com/en/articles/154-features-overview) |
| Eventzilla | `x-api-key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-eventzilla/manifest.yaml#L279-L287) | [Same name](https://developer.eventzilla.net/docs/) |
| Everhour | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-everhour/manifest.yaml#L1856-L1859) | [Credential](https://everhour.com/blog/how-to-use-siri-to-track-time-with-everhour/) |
| Evernote | `$auth.developer_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/evernote/evernote.app.mjs#L54) | [Credential](https://dev.evernote.com/legacy/doc/articles/dev_tokens) |
| Exchange Rates API | `access_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-exchange-rates/manifest.yaml#L1526-L1533) | [Same name](https://exchangeratesapi.io/documentation/) |
| EZOfficeInventory | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ezofficeinventory/manifest.yaml#L945-L954) | [Credential](https://ezo.io/ezofficeinventory/developers/) |
| F5 BIG-IP | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/F5BigIpApi.credentials.ts#L28) | [Credential](https://techdocs.f5.com/en-us/bigip-21-1-0/big-ip-declarative-api/big-ip-declarative-api.html) |
| Factorial | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-factorial/manifest.yaml#L1507-L1510) | [Same name](https://apidoc.factorialhr.com/docs/sdks) |
| FastBill | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-fastbill/manifest.yaml#L216-L221) | [Credential](https://apidocs.fastbill.com/fastbill/en/fundamentals.html) |
| Feishu | `app_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-feishu/manifest.yaml#L158-L165) | [Same name](https://open.feishu.cn/document/plugin-docs-center/getting-started/demo) |
| Fibery | `FIBERY_API_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/fibery/server.yaml#L20) | [Credential](https://developers.fibery.com/guides/getting-started/authentication) |
| FileScan.io | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/FilescanApi.credentials.ts#L26) | [Credential](https://github.com/filescanio/fsio-cli) |
| Fillout | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-fillout/manifest.yaml#L160-L168) | [Credential](https://www.fillout.com/help/api-reference/get-forms) |
| Finage | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-finage/manifest.yaml#L520-L524) | [Credential](https://finage.co.uk/blog/how-to-integrate-realtime-stock-market-data-api-into-your-trading-platform--66f1a992877807ff365512e6) |
| Finnhub | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-finnhub/manifest.yaml#L438-L444) | [Same name](https://finnhub.io/docs/api) |
| Fireberry | `$auth.api_access_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/fireberry/fireberry.app.mjs#L78) | [Credential](https://developers.fireberry.com/docs/authentication) |
| Firebolt | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-firebolt/source_firebolt/spec.json#L16-L20) | [Same name](https://firebolt.mintlify.app/guides/developing-with-firebolt/connecting-with-jdbc) |
| Firewalla | `FIREWALLA_MSP_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/firewalla-mcp-server/server.yaml#L23) | [Credential](https://docs.firewalla.net/) |
| Fleetio | `account_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-fleetio/manifest.yaml#L1938-L1942) | [Credential](https://developer.fleetio.com/docs/api/fleetio-developer-api) |
| Flexmail | `personal_access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-flexmail/manifest.yaml#L221-L229) | [Credential](https://en.support.flexmail.eu/article/1193-integrate-via-zapier-or-build-your-own-integration) |
| Flexport | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-flexport/manifest.yaml#L241-L244) | [Credential](https://developers.flexport.com/tutorials/using-api-credentials/) |
| Float | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-float/manifest.yaml#L749-L755) | [Credential](https://developer.float.com/overview_authentication.html) |
| Flowlu | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-flowlu/manifest.yaml#L1434-L1440) | [Same name](https://www.flowlu.com/api/) |
| Formbricks | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-formbricks/manifest.yaml#L180-L188) | [Credential](https://formbricks.com/docs/integrate/overview) |
| Form.io | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/FormIoApi.credentials.ts#L58) | [Credential](https://help.form.io/dev/authentication-and-authorization) |
| Formstack | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/FormstackApi.credentials.ts#L13) | [Credential](https://developers.formstack.com/reference/authentication) |
| Fortinet FortiGate | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/FortiGateApi.credentials.ts#L22) | [Credential](https://docs.fortinet.com/document/fortigate/7.4.4/administration-guide/940602/using-apis) |
| FreeAgent | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-free-agent-connector/manifest.yaml#L1691-L1695) | [Credential](https://dev.freeagent.com/docs/oauth) |
| Freightview | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-freightview/manifest.yaml#L151-L155) | [Same name](https://developer.freightview.com/freightview-v2.0.min.yaml) |
| FreshBooks | `oauth_access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-freshbooks/manifest.yaml#L442-L449) | [Credential](https://www.freshbooks.com/api/authentication) |
| Freshcaller | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-freshcaller/source_freshcaller/manifest.yaml#L685-L691) | [Credential](https://developers.freshcaller.com/api/) |
| Freshchat | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-freshchat/manifest.yaml#L504-L508) | [Credential](https://developers.freshchat.com/api/) |
| Freshsales (Freshworks CRM) | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/FreshworksCrmApi.credentials.ts#L18) | [Credential](https://developers.freshworks.com/crm/api/) |
| Freshservice | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/FreshserviceApi.credentials.ts#L13) | [Credential](https://api.freshservice.com/) |
| Front | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-front/manifest.yaml#L2047-L2050) | [Credential](https://dev.frontapp.com/reference/introduction) |
| Fulcrum | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-fulcrum/manifest.yaml#L703-L709) | [Credential](https://docs.fulcrumapp.com/reference/rest-api-auth) |
| Gainsight PX | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-gainsight-px/manifest.yaml#L1789-L1792) | [Credential](https://px-apidocs.gainsight.com/group/endpoint-engagementviewevent) |
| Genesys | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-genesys/source_genesys/spec.json#L16-L20) | [Credential](https://help.genesys.cloud/articles/create-an-oauth-client/) |
| GetResponse | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/GetResponseApi.credentials.ts#L18) | [Credential](https://apidocs.getresponse.com/v3/authentication) |
| Ghost | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/GhostAdminApi.credentials.ts#L27) | [Credential](https://docs.ghost.org/admin-api) |
| Giphy | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-giphy/manifest.yaml#L327-L334) | [Same name](https://developers.giphy.com/docs/) |
| GlassFrog | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-glassfrog/manifest.yaml#L1336-L1339) | [Credential](https://support.glassfrog.com/glassfrog-api-keys?hsLang=en) |
| Gleap | `$auth.secret_api_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/gleap/gleap.app.mjs#L116) | [Credential](https://docs.gleap.ai/en/articles/719-authentication) |
| Glide | `$auth.secret_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/glide/glide.app.mjs#L40) | [Credential](https://www.glideapps.com/docs/classic/classic-api/general/authentication) |
| Glif | `GLIF_API_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/glif/server.yaml#L19) | [Credential](https://docs.glif.app/API) |
| GNews | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-gnews/manifest.yaml#L658-L663) | [Credential](https://docs.gnews.io/authentication) |
| Goldcast | `access_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-goldcast/manifest.yaml#L3142-L3148) | [Credential](https://help.goldcast.io/en_US/general-integrations/22931655725723-how-to-create-an-api-token-in-goldcast) |
| GoLogin | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-gologin/manifest.yaml#L436-L440) | [Credential](https://gologin.com/docs/api-reference/introduction/quickstart) |
| Gong | `accessKeySecret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/GongApi.credentials.ts#L33) | [Credential](https://help.gong.io/apidocs/gong-api-overview) |
| Goody | `$auth.automation_api_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/goody/goody.app.mjs#L66) | [Credential](https://developer.ongoody.com/introduction/overview) |
| Gorgias | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-gorgias/manifest.yaml#L1163-L1168) | [Credential](https://docs.gorgias.com/en-US/rest-api-208286) |
| Gotify | `appApiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/GotifyApi.credentials.ts#L13) | [Credential](https://gotify.net/docs/pushmsg) |
| Granola | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-granola/manifest.yaml#L320-L329) | [Credential](https://docs.granola.ai/introduction) |
| Gravity Forms | `$auth.consumer_secret` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/gravity_forms/gravity_forms.app.mjs#L33) | [Credential](https://docs.gravityforms.com/rest-api-v2-basic-authentication/) |
| Greenhouse | `credentials.access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-greenhouse/manifest.yaml#L2587-L2590) | [Credential](https://support.greenhouse.io/hc/en-us/articles/15114161286043-Use-audit-log-with-API) |
| Gridly | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-gridly/source_gridly/spec.yaml#L10-L13) | [Credential](https://www.gridly.com/docs/api/) |
| Grist | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/GristApi.credentials.ts#L13) | [Credential](https://support.getgrist.com/rest-api/) |
| Gumroad | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/GumroadApi.credentials.ts#L13) | [Credential](https://gumroad.com/help/article/355-connect-ai-assistants-to-gumroad) |
| Guru | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-guru/manifest.yaml#L590-L595) | [Credential](https://developer.getguru.com/reference/authentication) |
| Gyazo | `GYAZO_ACCESS_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/gyazo/server.yaml#L18) | [Credential](https://gyazo.com/api/docs/auth) |
| HaloPSA | `client_secret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/HaloPSAApi.credentials.ts#L52) | [Same name](https://api.usehalo.com/reference/get_new-endpoint) |
| Harvest | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/HarvestApi.credentials.ts#L13) | [Credential](https://help.getharvest.com/api-v2/authentication-api/authentication/authentication/) |
| Help Scout | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-help-scout/manifest.yaml#L482-L486) | [Same name](https://developer.helpscout.com/mailbox-api/overview/authentication/) |
| HighLevel | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/HighLevelApi.credentials.ts#L18) | [Credential](https://help.gohighlevel.com/support/solutions/articles/48001060529-highlevel-api) |
| Home Assistant | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/HomeAssistantApi.credentials.ts#L31) | [Credential](https://contributors.home-assistant.io/core/internals/rest-api/) |
| Hub Planner | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-hubplanner/manifest.yaml#L2181-L2186) | [Credential](https://github.com/hubplanner/api) |
| Humanitix | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-humanitix/manifest.yaml#L206-L209) | [Credential](https://help.humanitix.com/en/articles/8888275-create-and-manage-api-keys-for-the-humanitix-public-api) |
| Humantic AI | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/HumanticAiApi.credentials.ts#L13) | [Credential](https://api.humantic.ai/) |
| Hummingbot | `HUMMINGBOT_API_PASSWORD` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/hummingbot-mcp/server.yaml#L22) | [Credential](https://hummingbot.org/hummingbot-api/) |
| HypeAuditor | `auth_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-hypeauditor/manifest.yaml#L745-L751) | [Credential](https://hypeauditor.com/api-integration/) |
| Hyperspell | `HYPERSPELL_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/hyperspell/server.yaml#L19) | [Credential](https://docs.hyperspell.com/api-reference/introduction) |
| Iaptic | `IAPTIC_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/iaptic/server.yaml#L19) | [Credential](https://www.iaptic.com/documentation/api/v3/) |
| IBM QRadar | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/QRadarApi.credentials.ts#L21) | [Credential](https://www.ibm.com/docs/en/qradar-common?topic=api-endpoint-documentation-supported-versions) |
| Illumina BaseSpace | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-illumina-basespace/manifest.yaml#L398-L405) | [Same name](https://developer.basespace.illumina.com/docs/content/documentation/rest-api/v1-api-reference) |
| Imagga | `api_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-imagga/manifest.yaml#L308-L315) | [Credential](https://docs.imagga.com/) |
| Imperva WAF | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ImpervaWafApi.credentials.ts#L28) | [Credential](https://github.com/imperva/imperva-web-api-composer/blob/master/src/assets/cwaf/json/cloud-waf-api-v2.json) |
| inFlow Inventory | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-inflowinventory/manifest.yaml#L582-L586) | [Credential](https://www.inflowinventory.com/support/cloud/inflows-api) |
| Infor Nexus | `secret_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-nexus-datasets/manifest.yaml#L80-L83) | [Credential](https://developer.infornexus.com/api/authentication-choices/hmac) |
| Insightful | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-insightful/manifest.yaml#L422-L431) | [Credential](https://developers.insightful.io/) |
| Insightly | `token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-insightly/manifest.yaml#L9110-L9116) | [Credential](https://support.insight.ly/en-us/Knowledge/Article/1447) |
| Instatus | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-instatus/manifest.yaml#L1104-L1108) | [Credential](https://instatus.com/help/api) |
| Intruder | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-intruder/manifest.yaml#L698-L704) | [Credential](https://developers.intruder.io/docs/creating-an-access-token) |
| Invoiced | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-invoiced/manifest.yaml#L674-L680) | [Credential](https://developer.invoiced.com/api) |
| Invoice Ninja | `apiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/InvoiceNinjaApi.credentials.ts#L26) | [Credential](https://invoiceninja.com/features/rest-api/) |
| IP2WHOIS | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ip2whois/manifest.yaml#L603-L609) | [Credential](https://www.ip2whois.com/developers-api) |
| Iterable | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/IterableApi.credentials.ts#L18) | [Credential](https://support.iterable.com/hc/en-us/articles/41044692130196-Getting-Started-with-Iterable-s-API) |
| JobNimbus | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-jobnimbus/manifest.yaml#L209-L218) | [Credential](https://developer.jobnimbus.com/docs/authorization) |
| Jotform | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/JotFormApi.credentials.ts#L13) | [Same name](https://www.jotform.com/developers/api/authentication/) |
| Judge.me Reviews | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-judge-me-reviews/manifest.yaml#L96-L100) | [Credential](https://judge.me/help/en/articles/8409180-using-judge-me-api) |
| Juniper Mist | `token` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MistApi.credentials.ts#L27) | [Credential](https://www.juniper.net/documentation/us/en/software/mist/automation-integration/topics/task/create-token-for-rest-api.html) |
| JustCall | `api_key_2` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-justcall/manifest.yaml#L279-L283) | [Credential](https://developer.justcall.io/reference/authentication) |
| Katana | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-katana/manifest.yaml#L1013-L1019) | [Credential](https://developer.katanamrp.com/docs/getting-started) |
| Keboola | `KBC_STORAGE_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/keboola-mcp/server.yaml#L21) | [Same name](https://api.keboola.com/) |
| Keka | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-keka/manifest.yaml#L335-L340) | [Same name](https://developers.keka.com/reference/authentication) |
| Kisi | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-kisi/manifest.yaml#L509-L511) | [Credential](https://help.kisi.io/platform/integrate_kisi/getting_started/generate_api_keys/) |
| Kissmetrics | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-kissmetrics/manifest.yaml#L251-L256) | [Credential](https://support.kissmetrics.io/reference/authorization) |
| Kit (ConvertKit) | `apiSecret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ConvertKitApi.credentials.ts#L20) | [Credential](https://help.kit.com/en/articles/2502635-podia-integration) |
| Klarna | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-klarna/manifest.yaml#L447-L453) | [Credential](https://docs.klarna.com/acquirer/klarna/get-started/integration-resilience/authentication/) |
| KoboToolbox | `token` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/KoBoToolboxApi.credentials.ts#L25) | [Credential](https://support.kobotoolbox.org/data_endpoint.html) |
| Langbase | `$auth.org_api_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/langbase/langbase.app.mjs#L49) | [Credential](https://langbase.com/docs/api-reference/api-keys) |
| Lara Translate | `LARA_ACCESS_KEY_SECRET` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/lara/server.yaml#L20) | [Same name](https://developers.laratranslate.com/docs/translator-class) |
| Leadfeeder | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-leadfeeder/manifest.yaml#L238-L242) | [Credential](https://docs.leadfeeder.com/api/public/authentication-354547m0) |
| lemlist | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/LemlistApi.credentials.ts#L19) | [Credential](https://help.lemlist.com/en/articles/4452694-find-and-use-the-lemlist-api) |
| Less Annoying CRM | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-less-annoying-crm/manifest.yaml#L403-L411) | [Credential](https://account.lessannoyingcrm.com/api_docs/v2/Getting_Started/Connect) |
| Lever | `credentials.refresh_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-lever-hiring/manifest.yaml#L2556-L2560) | [Credential](https://hire.lever.co/developer/documentation) |
| Lightspeed Retail | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-lightspeed-retail/manifest.yaml#L951-L957) | [Credential](https://x-series-api.lightspeedhq.com/docs/quick_start) |
| Lingvanex | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/LingvaNexApi.credentials.ts#L13) | [Credential](https://docs.lingvanex.com/faq) |
| Linnworks | `application_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-linnworks/source_linnworks/spec.json#L15-L19) | [Credential](https://apidocs.linnworks.net/reference/authentication) |
| Lokalise | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-lokalise/manifest.yaml#L213-L220) | [Credential](https://docs.lokalise.com/en/articles/1929556-api-and-ota-tokens) |
| LoneScale | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/LoneScaleApi.credentials.ts#L18) | [Credential](https://help-center.lonescale.com/en/articles/6454360-lonescale-public-api) |
| Luma | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-luma/manifest.yaml#L135-L141) | [Credential](https://docs.luma.com/reference/getting-started-with-your-api) |
| Mailcheck | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MailcheckApi.credentials.ts#L13) | [Credential](https://mailcheck.co/create-api-key) |
| MailerLite | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MailerLiteApi.credentials.ts#L19) | [Credential](https://developers.mailerlite.com/getting-started) |
| Mailtrap | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-mailtrap/manifest.yaml#L342-L348) | [Credential](https://docs.mailtrap.io/email-sandbox/setup/sandbox-api-integration) |
| Malcore | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MalcoreApi.credentials.ts#L26) | [Same name](https://malcore.readme.io/reference/upload) |
| Marketo | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-marketo/source_marketo/spec.json#L25-L30) | [Same name](https://experienceleague.adobe.com/en/docs/marketo-developer/marketo/rest/authentication?lang=en) |
| marketstack | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MarketstackApi.credentials.ts#L13) | [Credential](https://marketstack.com/faq) |
| Mattermost | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MattermostApi.credentials.ts#L18) | [Credential](https://docs.mattermost.com/developer/personal-access-tokens) |
| Mautic | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MauticApi.credentials.ts#L31) | [Credential](https://developer.mautic.org/NEW/source/includes/_api_authorization.md) |
| Medium | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MediumApi.credentials.ts#L13) | [Same name](https://github.com/Medium/medium-api-docs) |
| Mendeley | `client_refresh_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-mendeley/manifest.yaml#L624-L632) | [Credential](https://dev.mendeley.com/reference/topics/authorization_auth_code.html) |
| Mention | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-mention/manifest.yaml#L489-L493) | [Credential](https://dev.mention.com/current/src/index.html) |
| Mercado Libre | `MERCADO_LIBRE_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/mercado-libre/server.yaml#L22) | [Credential](https://global-selling.mercadolibre.com/devsite/mcp-server-from-mercado-libre) |
| Merge | `account_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-merge/manifest.yaml#L585-L592) | [Same name](https://docs.merge.dev/merge-unified/merge-link) |
| Metricool | `user_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-metricool/manifest.yaml#L1644-L1652) | [Credential](https://help.metricool.com/how-to-find-your-metricool-user-id-fabrt) |
| Microsoft SQL Server | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MicrosoftSql.credentials.ts#L31) | [Credential](https://learn.microsoft.com/en-us/sql/database-engine/configure-windows/logging-in-to-sql-server?view=sql-server-ver16) |
| Mindee | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MindeeApi.credentials.ts#L19) | [Credential](https://docs.mindee.com/integrations/api-keys) |
| MISP | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MispApi.credentials.ts#L18) | [Credential](https://www.misp-project.org/best-practices-for-misp-api-key-management/) |
| Missive | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-missive/manifest.yaml#L473-L477) | [Credential](https://missiveapp.com/docs/developers/rest-api/) |
| Mixmax | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-mixmax/manifest.yaml#L1217-L1221) | [Credential](https://success.mixmax.com/en/articles/11643056-mixmax-rest-api) |
| MNTN | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-mntn/manifest.yaml#L1259-L1263) | [Credential](https://mountain.com/integration/supermetrics/) |
| Mocean | `mocean-api-secret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MoceanApi.credentials.ts#L23) | [Same name](https://moceanapi.com/docs/v2) |
| Monica CRM | `apiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MonicaCrmApi.credentials.ts#L41) | [Credential](https://my.monicahq.com/docs/api/authentication-guide) |
| MSG91 | `authkey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/Msg91Api.credentials.ts#L14) | [Same name](https://docs.msg91.com/en/otp-widget/send-otp-1) |
| MySQL | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MySql.credentials.ts#L33) | [Same name](https://dev.mysql.com/doc/connector-python/en/connector-python-connectargs.html) |
| Nango | `$auth.nango_secret_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/nango/nango.app.mjs#L67) | [Credential](https://nango.dev/blog/how-to-build-a-gmail-api-integration-with-nango-and-claude) |
| NASA APIs | `api_key` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/NasaApi.credentials.ts#L18) | [Same name](https://api.nasa.gov/) |
| Nasdaq Data Link | `NASDAQ_DATA_LINK_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/nasdaq-data-link/server.yaml#L21) | [Credential](https://data.nasdaq.com/databases/SEP/documentation?anchor=sample-data) |
| Navan | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-navan/manifest.yaml#L106-L110) | [Same name](https://docs.navan.com/api/) |
| Needle | `NEEDLE_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/needle-mcp/server.yaml#L24) | [Same name](https://github.com/needle-ai/needle-mcp) |
| NetScaler ADC | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/NetscalerAdcApi.credentials.ts#L32) | [Credential](https://developer-docs.netscaler.com/us/en/adc-nitro-api/current-release/api-reference/configuration/systemadmuserinfo.html) |
| NetSuite | `token_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-netsuite/source_netsuite/spec.yaml#L39-L44) | [Credential](https://docs.oracle.com/en/cloud/saas/netsuite/ns-online-help/section_1515141510.html) |
| NewsAPI | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-news-api/manifest.yaml#L441-L444) | [Credential](https://newsapi.org/docs/authentication) |
| NewsData.io | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-newsdata-io/manifest.yaml#L170-L173) | [Credential](https://newsdata.io/documentation/v1/api-authentication) |
| Nexio | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-nexiopay/manifest.yaml#L290-L298) | [Credential](https://docs.nexiopay.com/docs/authentication) |
| Nextcloud | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/NextCloudApi.credentials.ts#L32) | [Credential](https://docs.nextcloud.com/server/stable/user_manual/en/files/access_webdav.html) |
| NinjaOne | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ninjaone-rmm/manifest.yaml#L349-L353) | [Same name](https://app.ninjaone.com/apidocs-beta/authorization/flows/client-credentials-flow) |
| NocoDB | `apiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/NocoDb.credentials.ts#L13) | [Credential](https://nocodb.com/docs/apis/authentication) |
| noCRM.io | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-nocrm/manifest.yaml#L381-L389) | [Credential](https://help.nocrm.io/en/articles/40-direct-integrations-with-api) |
| Northpass LMS | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-northpass-lms/manifest.yaml#L2586-L2590) | [Same name](https://developers.northpass.com/docs/api-authentication) |
| Nutshell | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-nutshell/manifest.yaml#L698-L703) | [Credential](https://developers.nutshell.com/docs/api-authentication) |
| OANDA | `$auth.personal_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/oanda/oanda.app.mjs#L71) | [Credential](https://developer.oanda.com/rest-live-v20/authentication/) |
| Omi | `OMI_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/omi/server.yaml#L20) | [Same name](https://github.com/BasedHardware/omi/blob/main/mcp/README.md) |
| Omnisend | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-omnisend/manifest.yaml#L211-L216) | [Credential](https://api-docs.omnisend.com/reference/authentication) |
| OnceHub | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-oncehub/manifest.yaml#L322-L330) | [Credential](https://help.oncehub.com/developers/overview/authentication) |
| One Simple API | `apiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/OneSimpleApi.credentials.ts#L13) | [Credential](https://onesimpleapi.com/docs/mcp) |
| Onfleet | `signingSecret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/OnfleetApi.credentials.ts#L20) | [Credential](https://docs.onfleet.com/reference/secrets) |
| ONLYOFFICE DocSpace | `DOCSPACE_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/onlyoffice-docspace/server.yaml#L21) | [Same name](https://github.com/ONLYOFFICE/docspace-mcp) |
| OpenAQ | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-openaq/manifest.yaml#L665-L669) | [Credential](https://docs.openaq.org/using-the-api/api-key) |
| OpenCTI | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/OpenCTIApi.credentials.ts#L21) | [Credential](https://docs.opencti.io/7.260828.0/reference/api/) |
| openFDA | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-openfda/manifest.yaml#L308-L316) | [Same name](https://open.fda.gov/apis/authentication/) |
| Opine | `OPINE_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/opine-mcp-server/server.yaml#L20) | [Credential](https://tryopine.com/blog/may-2025-opine-product-update) |
| Opinion Stage | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-opinion-stage/manifest.yaml#L162-L165) | [Credential](https://www.opinionstage.com/api-docs/index.html) |
| Oracle Database | `ORACLE_PASSWORD` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/oracle/server.yaml#L22) | [Credential](https://github.com/oracle/node-oracledb/blob/main/doc/src/user_guide/authentication_methods.rst) |
| Orb | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-orb/manifest.yaml#L3312-L3316) | [Credential](https://docs.withorb.com/essentials/api-keys) |
| Oura | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/OuraApi.credentials.ts#L18) | [Same name](https://cloud.ouraring.com/v2/docs) |
| Outbrain Amplify | `credentials.access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-outbrain-amplify/source_outbrain_amplify/spec.yaml#L24-L27) | [Credential](https://developer.outbrain.com/docs/amplify/api/authentication/) |
| Outlook | `refresh_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-outlook/manifest.yaml#L559-L564) | [Same name](https://learn.microsoft.com/en-us/exchange/reference/admin-api-authentication) |
| Outreach | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-outreach/manifest.yaml#L1906-L1912) | [Same name](https://developers.outreach.io/api/oauth) |
| Outseta | `$auth.api_secret` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/outseta/outseta.app.mjs#L82) | [Credential](https://go.outseta.com/support/kb/articles/d1QpxQE7/outsetas-rest-api?version=BWzyg29E) |
| Oveit | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-oveit/manifest.yaml#L155-L160) | [Same name](https://l.oveit.com/api-documentation/) |
| Oxylabs | `OXYLABS_PASSWORD` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/oxylabs/server.yaml#L20) | [Same name](https://github.com/oxylabs/langchain-oxylabs) |
| PandaDoc | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-pandadoc/manifest.yaml#L573-L581) | [Credential](https://developers.pandadoc.com/reference/api-key-authentication-process) |
| Paperform | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-paperform/manifest.yaml#L255-L263) | [Credential](https://paperform.readme.io/reference/getting-started-1) |
| Papersign | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-papersign/manifest.yaml#L152-L160) | [Credential](https://paperform.readme.io/reference/getting-started-1) |
| Partnerize | `user_api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-partnerize/manifest.yaml#L458-L466) | [Same name](https://api-docs.partnerize.com/partner/) |
| PartnerStack | `private_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-partnerstack/manifest.yaml#L387-L391) | [Credential](https://docs.partnerstack.com/docs/partnerstack-api) |
| PayFit | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-payfit/manifest.yaml#L90-L94) | [Credential](https://developers.payfit.io/docs/authentication-via-api-key) |
| Peekalink | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/PeekalinkApi.credentials.ts#L18) | [Credential](https://docs.peekalink.io/introduction) |
| Pendo | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-pendo/manifest.yaml#L7207-L7210) | [Credential](https://support.pendo.io/hc/en-us/articles/9491198203547-Pendo-integration-keys) |
| Pennylane | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-pennylane/manifest.yaml#L497-L501) | [Credential](https://pennylane.readme.io/docs/generating-my-api-token) |
| Pexels | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-pexels-api/manifest.yaml#L1872-L1875) | [Credential](https://help.pexels.com/hc/en-us/articles/900004904026-How-do-I-get-an-API-key) |
| PhantomBuster | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/PhantombusterApi.credentials.ts#L18) | [Credential](https://hub.phantombuster.com/docs/api) |
| Phyllo | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-phyllo/manifest.yaml#L409-L417) | [Credential](https://github.com/getphyllo/phyllo-connect-web) |
| Pica | `PICA_SECRET` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/pica/server.yaml#L23) | [Same name](https://docs.picaos.com/mcp-server/setup) |
| Planhat | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-planhat/manifest.yaml#L644-L651) | [Credential](https://www.planhat.com/developers/api/authentication-limits) |
| Plausible | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-plausible/manifest.yaml#L154-L157) | [Credential](https://plausible.io/docs/stats-api) |
| Plugged.in Proxy | `PLUGGEDIN_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/pluggedin-mcp-proxy/server.yaml#L23) | [Same name](https://github.com/VeriTeknik/pluggedin-mcp) |
| Polar Signals | `POLAR_SIGNALS_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/polar-signals/server.yaml#L22) | [Credential](https://www.polarsignals.com/blog/posts/2025/07/17/the-mcp-for-performance-engineering) |
| Polygon.io | `apiKey` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-polygon-stock-api/manifest.yaml#L215-L220) | [Credential](https://massive.com/blog/build-and-test-your-apis-with-polygon-io-postman-collection) |
| Poplar | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-poplar/manifest.yaml#L245-L254) | [Credential](https://docs.heypoplar.com/api) |
| PostgreSQL | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/Postgres.credentials.ts#L33) | [Same name](https://www.postgresql.org/docs/current/libpq-connect.html) |
| PrestaShop | `access_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-prestashop/manifest.yaml#L2453-L2461) | [Credential](https://docs.prestashop-project.org/v.8-documentation/user-guide/configuring-shop/advanced-parameters/webservice) |
| Pretix | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-pretix/manifest.yaml#L1309-L1317) | [Credential](https://docs.pretix.eu/dev/api/fundamentals.html) |
| Printify | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-printify/manifest.yaml#L222-L229) | [Credential](https://help.printify.com/hc/en-us/articles/4483626447249-How-can-I-generate-an-API-token) |
| Productboard | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-productboard/manifest.yaml#L816-L825) | [Credential](https://developer.productboard.com/reference/introduction) |
| Productive | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-productive/manifest.yaml#L2782-L2786) | [Credential](https://developer.productive.io/reference) |
| ProfitWell | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ProfitWellApi.credentials.ts#L13) | [Credential](https://learn.profitwell.com/help/profitwell-metrics/setup/get-started/google-sheets-integration) |
| Pushcut | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/PushcutApi.credentials.ts#L13) | [Credential](https://www.pushcut.io/support/integrations) |
| Pushover | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/PushoverApi.credentials.ts#L19) | [Credential](https://pushover.net/api) |
| Pylon | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-pylon/manifest.yaml#L941-L952) | [Credential](https://docs.usepylon.com/pylon-docs/developer/api) |
| Qonto | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-qonto/manifest.yaml#L148-L156) | [Credential](https://docs.qonto.com/api-reference/business-api/introduction/overview) |
| Qualtrics | `credentials.api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-qualtrics/manifest.yaml#L329-L333) | [Credential](https://developer-docs.qualtrics.com/docs/public-api/instructions/oauth-authentication/) |
| Qualys | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/QualysApi.credentials.ts#L28) | [Credential](https://docs.qualys.com/en/pm/api/index.htm) |
| QuestDB | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/QuestDb.credentials.ts#L31) | [Same name](https://questdb.com/docs/connect/compatibility/pgwire/python/) |
| Quickbase | `userToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/QuickBaseApi.credentials.ts#L21) | [Credential](https://help.quickbase.com/v1/docs/create-and-use-user-tokens) |
| RabbitMQ | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/RabbitMQ.credentials.ts#L33) | [Credential](https://www.rabbitmq.com/docs/uri-spec) |
| Rapid7 InsightVM | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/Rapid7InsightVmApi.credentials.ts#L36) | [Credential](https://help.rapid7.com/insightvm/en-us/api/integrations.html) |
| RD Station | `authorization.refresh_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-rd-station-marketing/manifest.yaml#L2597-L2601) | [Credential](https://developers.rdstation.com/reference/atualizar-access-token) |
| Recharge | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-recharge/manifest.yaml#L443-L448) | [Same name](https://docs.getrecharge.com/docs/partner-apps) |
| Recorded Future | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/RecordedFutureApi.credentials.ts#L24) | [Credential](https://docs.recordedfuture.com/reference/get-started) |
| Recruitee | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-recruitee/manifest.yaml#L760-L763) | [Credential](https://support.recruitee.com/en/articles/8213076-faq-api) |
| Ref | `REF_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/ref/server.yaml#L20) | [Same name](https://docs.ref.tools/plans/workflows/claude-code-hook) |
| ReferralHero | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-referralhero/manifest.yaml#L185-L190) | [Credential](https://support.referralhero.com/integrate/rest-api) |
| RentCast | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-rentcast/manifest.yaml#L298-L302) | [Credential](https://developers.rentcast.io/reference/getting-started-guide) |
| RepairShopr | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-repairshopr/manifest.yaml#L489-L493) | [Credential](https://api-docs.repairshopr.com/) |
| Reply.io | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-reply-io/manifest.yaml#L706-L709) | [Credential](https://support.reply.io/hc/reply-help-center/articles/api-keys) |
| Reprise | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-reprise/manifest.yaml#L938-L947) | [Credential](https://reprise.zendesk.com/hc/en-us/articles/52219302652187-The-Analytics-API) |
| Retail Express by Maropost | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-retailexpress-by-maropost/manifest.yaml#L2684-L2688) | [Credential](https://galaxy.maropost.com/kb/articles/152-generating-retail-express-api-keys) |
| Retently | `credentials.api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-retently/manifest.yaml#L273-L280) | [Credential](https://www.retently.com/docs/api/) |
| Rev | `$auth.client_api_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/rev/rev.app.mjs#L86) | [Credential](https://www.rev.com/api/authentication) |
| Revolut Merchant | `secret_api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-revolut-merchant/manifest.yaml#L172-L180) | [Credential](https://developer.revolut.com/docs/guides/merchant/get-started) |
| RingCentral | `auth_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ringcentral/manifest.yaml#L2222-L2228) | [Credential](https://developers.ringcentral.com/guide/authentication/auth-code-flow) |
| RISKEN | `RISKEN_ACCESS_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/risken/server.yaml#L22) | [Same name](https://github.com/ca-risken/risken-mcp-server) |
| Rocket.Chat | `authKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/RocketchatApi.credentials.ts#L24) | [Credential](https://developer.rocket.chat/v1-api/apidocs/generate-personal-access-token) |
| Rocketlane | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-rocketlane/manifest.yaml#L415-L423) | [Credential](https://developer.rocketlane.com/docs/authentication) |
| Ruddr | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ruddr/manifest.yaml#L513-L521) | [Credential](https://docs.ruddr.io/guides/authentication) |
| Rumble | `$auth.live_streaming_api_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/rumble/rumble.app.mjs#L21) | [Credential](https://rumble.support/help/how-to-use-rumble-s-live-stream-api) |
| Rundeck | `token` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/RundeckApi.credentials.ts#L25) | [Credential](https://docs.rundeck.com/docs/api/) |
| SafetyCulture | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-safetyculture/manifest.yaml#L420-L424) | [Credential](https://help.safetyculture.com/es/000067) |
| Sage HR | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-sage-hr/manifest.yaml#L423-L428) | [Credential](https://support.sage.hr/en/articles/18670683-authenticate-with-the-sage-hr-application-programming-interface) |
| Salesflare | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-salesflare/manifest.yaml#L370-L375) | [Credential](https://api.salesflare.com/docs) |
| Salesloft | `credentials.access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-salesloft/manifest.yaml#L1697-L1700) | [Credential](https://developer.salesloft.com/docs/platform/api-basics/oauth-authentication/) |
| Salesmate | `sessionToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/SalesmateApi.credentials.ts#L13) | [Same name](https://apidocs.salesmate.io/) |
| SAP Fieldglass | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-sap-fieldglass/manifest.yaml#L601-L604) | [Credential](https://help.sap.com/docs/SAP_Fieldglass/6663b745376e42bf8f5da08eea6677f0/ea00dcbe002748d09cc1fef57668bcc1.html?locale=en-US) |
| SavvyCal | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-savvycal/manifest.yaml#L127-L135) | [Credential](https://docs.savvycal.com/developers/authentication) |
| ScrapeGraphAI | `SGAI_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/scrapegraph/server.yaml#L18) | [Same name](https://github.com/scrapegraphai/scrapegraph-mcp) |
| Scrapezy | `SCRAPEZY_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/scrapezy/server.yaml#L19) | [Same name](https://scrapezy.com/blog/mcp-beta-launch) |
| SeaTable | `token` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/SeaTableApi.credentials.ts#L57) | [Credential](https://api.seatable.com/reference/authentication) |
| Secoda | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-secoda/manifest.yaml#L493-L496) | [Credential](https://docs.secoda.co/api/authentication) |
| SecurityScorecard | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/SecurityScorecardApi.credentials.ts#L13) | [Credential](https://securityscorecard.readme.io/docs/getting-started) |
| Sekoia.io | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/SekoiaApi.credentials.ts#L21) | [Credential](https://docs.sekoia.com/developer/api/) |
| SendPulse | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-sendpulse/manifest.yaml#L228-L233) | [Credential](https://sendpulse.com/knowledge-base/app-directory/api-keys) |
| Sendspark | `$auth.api_secret_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/sendspark/sendspark.app.mjs#L30) | [Credential](https://www.sendspark.com/video-platform/api-webhooks) |
| Sendy | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/SendyApi.credentials.ts#L20) | [Credential](https://sendy.co/api) |
| Senseforce | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-senseforce/manifest.yaml#L197-L204) | [Credential](https://manual.senseforce.io/manual/sf-platform/public-api/endpoints) |
| Serpstat | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-serpstat/manifest.yaml#L1100-L1103) | [Credential](https://help.serpstat.com/en/articles/15956919-serpstat-api) |
| seven.io | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/Sms77Api.credentials.ts#L19) | [Credential](https://docs.seven.io/en/rest-api/authentication) |
| Sharetribe | `oauth_access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-sharetribe/manifest.yaml#L520-L526) | [Credential](https://www.sharetribe.com/api-reference/authentication.html) |
| Shift4 | `$auth.api_key_secret` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/shift4/shift4.app.mjs#L100) | [Credential](https://github.com/shift4developer/shift4-woocommerce) |
| Shiftbase | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-shiftbase/manifest.yaml#L1443-L1447) | [Credential](https://help.shiftbase.com/full-api-access) |
| ShopWired | `api_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-shopwired/manifest.yaml#L784-L792) | [Credential](https://help.shopwired.io/api/authentication) |
| Shortcut | `api_key_2` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-shortcut/manifest.yaml#L1248-L1252) | [Credential](https://developer.shortcut.com/api/rest/v4/) |
| Short.io | `SHORT_IO_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/short-io/server.yaml#L22) | [Same name](https://github.com/short-io/shortio-cli) |
| Shuffle | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ShufflerApi.credentials.ts#L27) | [Credential](https://shuffler.io/docs/API) |
| Shutterstock | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-shutterstock/manifest.yaml#L397-L405) | [Credential](https://www.shutterstock.com/developers/documentation/getting-started) |
| Sigma Computing | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-sigma-computing/manifest.yaml#L353-L360) | [Credential](https://help.sigmacomputing.com/reference/get-started-sigma-api) |
| SIGNL4 | `teamSecret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/Signl4Api.credentials.ts#L13) | [Credential](https://docs.signl4.com/samples/code-samples/) |
| SignNow | `auth_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-signnow/manifest.yaml#L734-L742) | [Credential](https://docs.signnow.com/docs/signnow/welcome) |
| SimFin | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-simfin/manifest.yaml#L268-L272) | [Credential](https://simfin.readme.io/reference/getting-started-1) |
| Simplecast | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-simplecast/manifest.yaml#L296-L304) | [Credential](https://apidocs.simplecast.com/) |
| Simplesat | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-simplesat/manifest.yaml#L199-L204) | [Credential](https://help.simplesat.io/en/articles/4020334-api-keys-management) |
| Smaily | `api_password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-smaily/manifest.yaml#L808-L814) | [Credential](https://smaily.com/help/api/general/create-api-user/) |
| SmartReach | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-smartreach/manifest.yaml#L97-L100) | [Credential](https://smartreach.io/api_docs) |
| Smartsheet | `credentials.access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-smartsheets/source_smartsheets/spec.json#L66-L70) | [Credential](https://developers.smartsheet.com/api/smartsheet/guides/basics/authentication) |
| Smartwaiver | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-smartwaiver/manifest.yaml#L193-L200) | [Credential](https://api.smartwaiver.com/docs/v4/) |
| smsmode | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-smsmode-sms/manifest.yaml#L316-L326) | [Credential](https://developer.smsmode.com/commons/v1/) |
| Snapchat Marketing | `refresh_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-snapchat-marketing/manifest.yaml#L5012-L5017) | [Same name](https://developers.snap.com/api/marketing-api/Ads-API/authentication) |
| SolarWinds Observability | `apiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/SolarWindsObservabilityApi.credentials.ts#L37) | [Credential](https://documentation.solarwinds.com/en/success_center/observability/content/api/api.htm) |
| SolarWinds Service Desk | `api_key_2` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-solarwinds-service-desk/manifest.yaml#L1347-L1354) | [Credential](https://documentation.solarwinds.com/en/success_center/swsd/content/completeguidetoswsd/token-authentication-for-api-integration.htm) |
| SpotlerCRM | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-spotlercrm/manifest.yaml#L383-L392) | [Credential](https://support.reallysimplesystems.com/api-v4/) |
| Sprout Social | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-sprout-social/manifest.yaml#L2226-L2229) | [Credential](https://api.sproutsocial.com/docs/) |
| Squarespace | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-squarespace/manifest.yaml#L280-L288) | [Credential](https://developers.squarespace.com/commerce-apis/authentication-and-permissions) |
| Stackby | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/StackbyApi.credentials.ts#L13) | [Credential](https://help.stackby.com/es/articles/124-how-to-get-your-api-key-in-stackby) |
| StackGen | `STACKGEN_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/stackgen/server.yaml#L24) | [Credential](https://docs.stackgen.com/infraops/setup/paired-token) |
| Stigg | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-stigg/manifest.yaml#L147-L152) | [Credential](https://docs.stigg.io/documentation/getting-started/get-started-with-api) |
| StockData | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-stockdata/manifest.yaml#L284-L288) | [Credential](https://www.stockdata.org/documentation) |
| StrangeBee Cortex | `cortexApiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/CortexApi.credentials.ts#L18) | [Credential](https://docs.strangebee.com/cortex/api/api-guide/) |
| Strapi | `apiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/StrapiTokenApi.credentials.ts#L18) | [Credential](https://docs.strapi.io/cms/features/api-tokens) |
| Strava | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-strava/manifest.yaml#L147-L151) | [Same name](https://developers.strava.com/docs/authentication/) |
| Supadata | `SUPADATA_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/supadata/server.yaml#L24) | [Same name](https://github.com/supadata-ai/mcp) |
| SurveyCTO | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-surveycto/source_surveycto/spec.yaml#L22-L26) | [Credential](https://developer.surveycto.com/) |
| SurveyMonkey | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/SurveyMonkeyApi.credentials.ts#L13) | [Credential](https://api.surveymonkey.com/v3/docs) |
| SurveySparrow | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-survey-sparrow/manifest.yaml#L1473-L1479) | [Same name](https://developers.surveysparrow.com/rest-apis/Introduction/) |
| Survicate | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-survicate/manifest.yaml#L314-L318) | [Credential](https://developers.survicate.com/data-export/setup/) |
| Suzieq | `SUZIEQ_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/suzieq/server.yaml#L19) | [Credential](https://suzieq.readthedocs.io/en/latest/rest-server/) |
| SyncroMSP | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/SyncroMspApi.credentials.ts#L13) | [Credential](https://api-docs.syncromsp.com/) |
| Sysdig | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/SysdigApi.credentials.ts#L21) | [Credential](https://docs.sysdig.com/en/developer-tools/sysdig-api/) |
| systeme.io | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-systeme/manifest.yaml#L231-L235) | [Credential](https://developer.systeme.io/reference/api) |
| Taboola | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-taboola/manifest.yaml#L244-L248) | [Same name](https://developers.taboola.com/backstage-api/reference/client-credentials-flow) |
| Taiga | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/TaigaApi.credentials.ts#L19) | [Same name](https://docs.taiga.io/api.html) |
| Tapfiliate | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/TapfiliateApi.credentials.ts#L13) | [Credential](https://tapfiliate.com/docs/rest/) |
| Teamwork | `TW_MCP_BEARER_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/teamwork/server.yaml#L22) | [Credential](https://apidocs.teamwork.com/guides/desk/authentication) |
| Tembo | `TEMBO_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/tembo/server.yaml#L18) | [Same name](https://www.tembo.io/blog/announcing-tembo-api-sdk-mcp) |
| Tempo | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-tempo/manifest.yaml#L813-L819) | [Credential](https://help.tempo.io/timesheets/latest/using-rest-api-integrations) |
| Temporal | `TEMPORAL_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/temporal/server.yaml#L22) | [Same name](https://docs.temporal.io/cloud/api-keys) |
| Testkube | `TK_ACCESS_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/testkube/server.yaml#L33) | [Same name](https://docs.testkube.io/articles/mcp-tools) |
| TestRail | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-testrail/manifest.yaml#L1071-L1076) | [Credential](https://support.testrail.com/hc/en-us/articles/7077039051284-Accessing-the-TestRail-API) |
| The Guardian | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-the-guardian-api/manifest.yaml#L131-L138) | [Credential](https://open-platform.theguardian.com/documentation/) |
| TheHive | `ApiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/TheHiveProjectApi.credentials.ts#L18) | [Credential](https://docs.strangebee.com/thehive/user-guides/manage-user-settings/) |
| The New York Times | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-nytimes/manifest.yaml#L1770-L1774) | [Credential](https://github.com/nytimes/public_api_specs) |
| ThingsBoard | `THINGSBOARD_PASSWORD` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/thingsboard/server.yaml#L31) | [Same name](https://github.com/thingsboard/thingsboard-mcp) |
| Thinkific | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-thinkific/manifest.yaml#L485-L491) | [Credential](https://developers.thinkific.com/api/api-documentation) |
| Thrive Learning | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-thrive-learning/manifest.yaml#L179-L183) | [Credential](https://docs.thrivelearning.com/apidocs/authentication) |
| Ticketmaster | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ticketmaster/manifest.yaml#L284-L287) | [Credential](https://developer.ticketmaster.com/products-and-docs/apis/discovery-api/v2/) |
| Ticket Tailor | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-tickettailor/manifest.yaml#L432-L438) | [Credential](https://developers.tickettailor.com/docs/intro/) |
| TickTick | `authorization.client_access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ticktick/manifest.yaml#L757-L763) | [Credential](https://developer.ticktick.com/docs/index.html#/openapi) |
| Timely | `bearer_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-timely/manifest.yaml#L268-L273) | [Credential](https://www.timely.com/help/handbook/tips-tricks/getting-started-with-timelys-api/) |
| tinyEmail | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-tinyemail/manifest.yaml#L163-L167) | [Credential](https://docs.tinyemail.com/docs/tiny-email/tinyemail) |
| TMDb | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-tmdb/manifest.yaml#L19816-L19820) | [Same name](https://developer.themoviedb.org/docs/authentication-application) |
| Todoist | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/TodoistApi.credentials.ts#L17) | [Credential](https://developer.todoist.com/) |
| Toggl Track | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/TogglApi.credentials.ts#L24) | [Credential](https://engineering.toggl.com/docs/authentication/) |
| Track PMS | `api_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-track-pms/manifest.yaml#L7209-L7214) | [Credential](https://developer.trackhs.com/docs/authentication) |
| Trellix ePolicy Orchestrator | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/TrellixEpoApi.credentials.ts#L29) | [Credential](https://docs.trellix.com/docs/web-api-basics) |
| Tremendous | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-tremendous/manifest.yaml#L316-L325) | [Credential](https://developers.tremendous.com/docs/introduction) |
| Triple Whale | `TRIPLEWHALE_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/triplewhale/server.yaml#L19) | [Credential](https://kb.triplewhale.com/en/articles/15656798-triple-whale-mcp) |
| Trustpilot | `credentials.access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-trustpilot/manifest.yaml#L258-L262) | [Credential](https://developers.trustpilot.com/authentication) |
| Twelve Data | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-twelve-data/manifest.yaml#L799-L803) | [Credential](https://twelvedata.com/docs) |
| Tyntec SMS | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-tyntec-sms/manifest.yaml#L903-L906) | [Credential](https://api.tyntec.com/reference/sms/current.html) |
| Unleashed Software | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/UnleashedSoftwareApi.credentials.ts#L19) | [Credential](https://apidocs.unleashedsoftware.com/AuthenticationHelp) |
| UpLead | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/UpleadApi.credentials.ts#L13) | [Credential](https://docs.uplead.com/) |
| UpPromote | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-uppromote/manifest.yaml#L162-L170) | [Credential](https://aff-api.uppromote.com/docs/v2) |
| uProc | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/UProcApi.credentials.ts#L26) | [Credential](https://uproc.io/terms/) |
| urlscan.io | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/UrlScanIoApi.credentials.ts#L18) | [Credential](https://urlscan.io/docs/api/) |
| US Census | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-us-census/manifest.yaml#L119-L125) | [Credential](https://api.census.gov/data/key_signup.html) |
| UserVoice | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-uservoice/manifest.yaml#L1688-L1692) | [Credential](https://developer.uservoice.com/docs/api/api-key/) |
| Vantage | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-vantage/manifest.yaml#L500-L506) | [Credential](https://docs.vantage.sh/vantage_account) |
| Veeqo | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-veeqo/manifest.yaml#L446-L450) | [Credential](https://developer.veeqo.com/getting-started/authentication) |
| Venafi TLS Protect | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/VenafiTlsProtectCloudApi.credentials.ts#L34) | [Credential](https://docs.venafi.cloud/api/obtaining-api-key/) |
| Vero | `authToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/VeroApi.credentials.ts#L13) | [Credential](https://help.getvero.com/api-reference/overview) |
| Vertica | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/VerticaApi.credentials.ts#L40) | [Credential](https://docs.vertica.com/26.3.x/en/security-and-authentication/client-authentication/hash-authentication/passwords/) |
| VeyraX | `VEYRAX_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/veyrax/server.yaml#L19) | [Credential](https://github.com/VeyraX/veyrax-mcp) |
| VictoriaMetrics | `VM_INSTANCE_BEARER_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/victoriametrics/server.yaml#L26) | [Credential](https://docs.victoriametrics.com/helm/victoria-metrics-mcp/) |
| Vitally | `secret_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-vitally/manifest.yaml#L294-L299) | [Credential](https://docs.vitally.io/en/articles/9880649-rest-api-overview) |
| VWO | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-vwo/manifest.yaml#L606-L610) | [Credential](https://developers.vwo.com/reference/authentication-for-personal-use-of-api-1) |
| Watchmode | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-watchmode/manifest.yaml#L330-L337) | [Credential](https://api.watchmode.com/docs) |
| Wekan | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/WekanApi.credentials.ts#L27) | [Credential](https://github.com/wekan/wekan/blob/main/docs/API/REST-API.md) |
| When I Work | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-when-i-work/manifest.yaml#L501-L505) | [Same name](https://help.wheniwork.com/articles/getting-access-to-the-when-i-work-api-computer/) |
| WolframAlpha | `WOLFRAM_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/wolfram-alpha/server.yaml#L19) | [Credential](https://products.wolframalpha.com/api/documentation) |
| Workable | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/WorkableApi.credentials.ts#L24) | [Credential](https://workable.readme.io/reference/generate-an-access-token) |
| WorkflowMax | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-workflowmax/manifest.yaml#L1096-L1101) | [Same name](https://support.workflowmax.com/hc/en-us/articles/28754786654233-API-authentication) |
| WorkRamp | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-workramp/manifest.yaml#L857-L860) | [Credential](https://developers.workramp.com/) |
| Wrike | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-wrike/manifest.yaml#L1331-L1338) | [Same name](https://developers.wrike.com/oauth-20-authorization/) |
| Wufoo | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/WufooApi.credentials.ts#L18) | [Credential](https://wufoo.github.io/docs/) |
| Xsolla | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-xsolla/manifest.yaml#L249-L259) | [Credential](https://developers.xsolla.com/api/igs-bb/overview/) |
| Yandex Metrica | `auth_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-yandex-metrica/source_yandex_metrica/spec.yaml#L12-L16) | [Credential](https://yandex.com/dev/metrika/en/intro/authorization) |
| Yotpo | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-yotpo/manifest.yaml#L214-L221) | [Same name](https://apidocs.yotpo.com/reference/yotpo-authentication) |
| You Need A Budget (YNAB) | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-you-need-a-budget-ynab/manifest.yaml#L241-L245) | [Credential](https://api.ynab.com/) |
| Zabbix | `apiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ZabbixApi.credentials.ts#L34) | [Credential](https://www.zabbix.com/documentation/current/en/manual/api) |
| Zammad | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ZammadTokenAuthApi.credentials.ts#L21) | [Credential](https://docs.zammad.org/en/latest/api/intro.html) |
| ZapSign | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-zapsign/manifest.yaml#L161-L171) | [Credential](https://docs.zapsign.com.br/english/getting-started) |
| Zenefits | `token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-zenefits/manifest.yaml#L1715-L1721) | [Credential](https://developers.zenefits.com/) |
| Zenloop | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-zenloop/source_zenloop/spec.json#L9-L12) | [Credential](https://docs.zenloop.com/reference/authentication) |
| Zerodha Kite Connect | `KITE_API_SECRET` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/zerodha-kite/server.yaml#L22) | [Credential](https://kite.trade/docs/connect/v3/user/) |
| Zonka Feedback | `auth_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-zonka-feedback/manifest.yaml#L343-L351) | [Credential](https://developers.zonkafeedback.com/docs/api-and-webhooks) |
| Zscaler ZIA | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ZscalerZiaApi.credentials.ts#L63) | [Credential](https://help.zscaler.com/zia/api-getting-started) |
| Zulip | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ZulipApi.credentials.ts#L28) | [Credential](https://zulip.com/api/api-keys) |
