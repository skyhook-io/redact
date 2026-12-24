# API keys and tokens that redact recognizes, by service

We test **1,089 services**. To check what gets hidden, look for your service under [token formats](#known-by-format), [setting names](#known-by-name) or [connector fields](#connector-fields).

- For **316 services**, tests cover at least one token format without a field name.
- For **249 more**, tests use named settings such as `DEEPGRAM_API_KEY`.
- Another [524 integrations](#connector-fields) use 137 distinct field paths. The same rule can cover many products.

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

Each row links to the connector code or schema that uses the field. The name belongs to that integration and may differ from the service's own SDK. Dots indicate nesting. Docker MCP rows use the environment variable supplied by the server configuration.

We test each field with synthetic values in JSON text and parsed objects. The service name and request ID must stay readable. We also test environment variables in shell assignments and Kubernetes manifests. These tests exercise shared rules without adding a detector for every service.

| Service | Field | Source |
|---|---|---|
| 100ms | `management_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-100ms/manifest.yaml#L443-L456) |
| 7shifts | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-7shifts/manifest.yaml#L696-L703) |
| Abstract API | `$auth.email_validation_api_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/abstract/abstract.app.mjs#L32) |
| Action Network | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ActionNetworkApi.credentials.ts#L19) |
| ActiveCampaign | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ActiveCampaignApi.credentials.ts#L24) |
| Acuity Scheduling | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/AcuitySchedulingApi.credentials.ts#L19) |
| Acumbamail | `$auth.auth_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/acumbamail/acumbamail.app.mjs#L38) |
| Adalo | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/AdaloApi.credentials.ts#L13) |
| Adjust | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-adjust/source_adjust/manifest.yaml#L77-L78) |
| Affinity | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/AffinityApi.credentials.ts#L13) |
| Agile CRM | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/AgileCrmApi.credentials.ts#L20) |
| Aha! | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-aha/manifest.yaml#L2334-L2337) |
| Aircall | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-aircall/manifest.yaml#L1148-L1155) |
| AirOps | `$auth.workspace_api_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/airops/airops.app.mjs#L9) |
| Airtop | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/AirtopApi.credentials.ts#L20) |
| Akeneo | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-akeneo/manifest.yaml#L480-L484) |
| AlienVault OTX | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/AlienVaultApi.credentials.ts#L27) |
| Alpaca | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-alpaca-broker-api/manifest.yaml#L346-L354) |
| Alpha Vantage | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-alpha-vantage/manifest.yaml#L301-L305) |
| APITemplate.io | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ApiTemplateIoApi.credentials.ts#L18) |
| Appcues | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-appcues/manifest.yaml#L381-L386) |
| Appfigures | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-appfigures/manifest.yaml#L458-L461) |
| AppFollow | `api_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-appfollow/manifest.yaml#L176-L180) |
| AppsFlyer | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-appsflyer/source_appsflyer/spec.json#L14-L17) |
| Apptivo | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-apptivo/manifest.yaml#L228-L236) |
| Ashby | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ashby/manifest.yaml#L4010-L4017) |
| Atlan | `ATLAN_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/atlan/server.yaml#L22) |
| Audiense Insights | `AUDIENSE_CLIENT_SECRET` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/audiense-insights/server.yaml#L19) |
| Autopilot | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/AutopilotApi.credentials.ts#L13) |
| aviationstack | `access_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-aviationstack/manifest.yaml#L350-L358) |
| Avni | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-avni/manifest.yaml#L687-L690) |
| Awin | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-awin-advertiser/manifest.yaml#L360-L367) |
| Ayrshare | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ayrshare/manifest.yaml#L1062-L1066) |
| Babelforce | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-babelforce/manifest.yaml#L454-L458) |
| BambooHR | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/BambooHrApi.credentials.ts#L19) |
| Bannerbear | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/BannerbearApi.credentials.ts#L13) |
| Basecamp | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-basecamp/manifest.yaml#L267-L270) |
| Baserow | `token` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/BaserowTokenApi.credentials.ts#L24) |
| Beagle Security | `BEAGLE_SECURITY_API_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/beagle-security/server.yaml#L20) |
| Beamer | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-beamer/manifest.yaml#L95-L99) |
| Beeminder | `authToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/BeeminderApi.credentials.ts#L18) |
| BigMailer | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-bigmailer/manifest.yaml#L473-L481) |
| Bitly | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/BitlyApi.credentials.ts#L13) |
| BitMEX | `$auth.api_secret` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/bitmex/bitmex.app.mjs#L88) |
| Bitrefill | `BITREFILL_API_SECRET` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/bitrefill/server.yaml#L20) |
| BlazeMeter | `$auth.api_secret` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/blazemeter/blazemeter.app.mjs#L71) |
| BlueTally | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-bluetally/manifest.yaml#L126-L135) |
| BoldSign | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-boldsign/manifest.yaml#L418-L426) |
| Brandfetch | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/BrandfetchApi.credentials.ts#L18) |
| Braze | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-braze/manifest.yaml#L741-L745) |
| Breezy HR | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-breezy-hr/manifest.yaml#L251-L258) |
| Brex | `user_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-brex/manifest.yaml#L265-L272) |
| Bright Data | `BRIGHTDATA_API_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/brightdata/server.yaml#L28) |
| Bubble | `apiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/BubbleApi.credentials.ts#L13) |
| Buzzsprout | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-buzzsprout/manifest.yaml#L139-L143) |
| Bybit | `$auth.secret_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/bybit/bybit.app.mjs#L340) |
| CallRail | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-callrail/manifest.yaml#L267-L270) |
| Campaign Monitor | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-campaign-monitor/manifest.yaml#L436-L441) |
| Campayn | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-campayn/manifest.yaml#L177-L184) |
| Canny | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-canny/manifest.yaml#L410-L418) |
| Capsule CRM | `bearer_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-capsule-crm/manifest.yaml#L625-L634) |
| Carbon Black | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/CarbonBlackApi.credentials.ts#L28) |
| Care Quality Commission | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-care-quality-commission/manifest.yaml#L238-L246) |
| Cart.com | `credentials.user_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-cart/source_cart/spec.json#L33-L37) |
| Castmagic | `$auth.secret_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/castmagic/castmagic.app.mjs#L21) |
| Castor EDC | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-castor-edc/manifest.yaml#L1015-L1020) |
| CData Connect Cloud | `CDATA_PAT` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/cdata-connectcloud/server.yaml#L19) |
| Chameleon | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-chameleon/manifest.yaml#L551-L556) |
| ChargeDesk | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-chargedesk/manifest.yaml#L233-L238) |
| Chargify | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-chargify/manifest.yaml#L216-L221) |
| CharmHealth | `CHARMHEALTH_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/charmhealth-mcp-server/server.yaml#L22) |
| ChartMogul | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-chartmogul/manifest.yaml#L931-L938) |
| ChatBot | `$auth.developer_access_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/chatbot/chatbot.app.mjs#L9) |
| Chift | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-chift/manifest.yaml#L223-L227) |
| Chroma | `CHROMA_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/chroma/server.yaml#L18) |
| Churnkey | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-churnkey/manifest.yaml#L78-L82) |
| Cin7 | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-cin7/manifest.yaml#L901-L906) |
| Cisco Secure Endpoint | `clientSecret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/CiscoSecureEndpointApi.credentials.ts#L60) |
| Cisco Umbrella | `secret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/CiscoUmbrellaApi.credentials.ts#L46) |
| Claris FileMaker | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/FileMaker.credentials.ts#L31) |
| ClickFunnels | `$auth.api_access_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/clickfunnels/clickfunnels.app.mjs#L132) |
| Clockify | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ClockifyApi.credentials.ts#L18) |
| Clockodo | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-clockodo/manifest.yaml#L626-L634) |
| Close | `CLOSE_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/close/server.yaml#L22) |
| Cloudbeds | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-cloudbeds/manifest.yaml#L261-L264) |
| Cloudpress | `$auth.personal_access_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/cloudpress/cloudpress.app.mjs#L75) |
| Coassemble | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-coassemble/manifest.yaml#L134-L142) |
| Cockpit CMS | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/CockpitApi.credentials.ts#L20) |
| Coda | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/CodaApi.credentials.ts#L13) |
| Codefresh | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-codefresh/manifest.yaml#L445-L450) |
| CoinAPI | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-coin-api/manifest.yaml#L586-L589) |
| CoinMarketCap | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-coinmarketcap/manifest.yaml#L801-L804) |
| CommCare | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-commcare/source_commcare/spec.yaml#L11-L16) |
| commercetools | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-commercetools/source_commercetools/manifest.yaml#L162-L165) |
| Commission Junction (CJ Affiliate) | `personal_access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-commission-junction/manifest.yaml#L359-L368) |
| Concord | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-concord/manifest.yaml#L302-L307) |
| Context7 | `CONTEXT7_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/context7/server.yaml#L23) |
| ConvertAPI | `apiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ConvertApi.credentials.ts#L27) |
| Copper | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/CopperApi.credentials.ts#L18) |
| Countercyclical | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-countercyclical/manifest.yaml#L100-L104) |
| CrateDB | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/CrateDb.credentials.ts#L31) |
| Criteo | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-criteo-marketing/manifest.yaml#L445-L450) |
| CSVBox | `$auth.secret_api_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/csvbox/csvbox.app.mjs#L27) |
| Currents | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/CurrentsApi.credentials.ts#L18) |
| Customerly | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-customerly/manifest.yaml#L469-L473) |
| Cylera | `CYLERA_PASSWORD` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/cylera-mcp-server/server.yaml#L26) |
| Dappier | `DAPPIER_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/dappier/server.yaml#L19) |
| Dart AI | `DART_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/dart/server.yaml#L19) |
| DataForSEO | `$auth.api_password` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/dataforseo/dataforseo.app.mjs#L202) |
| Datascope | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-datascope/manifest.yaml#L705-L708) |
| Decodo | `$auth.web_scraping_api_password` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/decodo/decodo.app.mjs#L16) |
| DeepL | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/DeepLApi.credentials.ts#L18) |
| deepset | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/destination-deepset/destination_deepset/spec.json#L12-L16) |
| Demio | `apiSecret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/DemioApi.credentials.ts#L20) |
| Deputy | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-deputy/manifest.yaml#L335-L339) |
| DevHub CMS | `DEVHUB_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/devhub-cms/server.yaml#L19) |
| DevRev | `$auth.personal_access_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/devrev/devrev.app.mjs#L178) |
| DFIR-IRIS | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/DfirIrisApi.credentials.ts#L36) |
| DHL | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/DhlApi.credentials.ts#L13) |
| DingConnect | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ding-connect/manifest.yaml#L332-L341) |
| Discogs | `$auth.personal_access_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/discogs/discogs.app.mjs#L65) |
| Discourse | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/DiscourseApi.credentials.ts#L26) |
| Disqus | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/DisqusApi.credentials.ts#L13) |
| Dixa | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-dixa/manifest.yaml#L379-L382) |
| DocuSeal | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-docuseal/manifest.yaml#L204-L211) |
| Dodo Payments | `DODO_PAYMENTS_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/dodo-payments/server.yaml#L22) |
| Dolibarr | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-dolibarr/manifest.yaml#L791-L795) |
| Dremio | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-dremio/manifest.yaml#L126-L129) |
| Drift | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/DriftApi.credentials.ts#L13) |
| Drip | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-drip/manifest.yaml#L482-L488) |
| Dropcontact | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/DropcontactApi.credentials.ts#L18) |
| Dust | `bearer_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-dust/manifest.yaml#L909-L914) |
| Easypromos | `bearer_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-easypromos/manifest.yaml#L300-L305) |
| e-conomic | `app_secret_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-e-conomic/manifest.yaml#L1306-L1314) |
| Ecwid | `$auth.client_secret` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/ecwid/ecwid.app.mjs#L8) |
| EduBase | `EDUBASE_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/edubase/server.yaml#L19) |
| E-Goi | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/EgoiApi.credentials.ts#L16) |
| Elastic Email | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-elasticemail/manifest.yaml#L373-L377) |
| EmailOctopus | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-emailoctopus/manifest.yaml#L418-L425) |
| Emelia | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/EmeliaApi.credentials.ts#L13) |
| Employment Hero | `refresh_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-employment-hero/manifest.yaml#L642-L651) |
| Encharge | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-encharge/manifest.yaml#L235-L241) |
| Encodian | `$auth.encodian_flowr_api_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/encodian/encodian.app.mjs#L49) |
| ERPNext | `apiSecret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ERPNextApi.credentials.ts#L25) |
| Eventee | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-eventee/manifest.yaml#L233-L241) |
| Eventzilla | `x-api-key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-eventzilla/manifest.yaml#L279-L287) |
| Everhour | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-everhour/manifest.yaml#L1856-L1859) |
| Evernote | `$auth.developer_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/evernote/evernote.app.mjs#L54) |
| Exchange Rates API | `access_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-exchange-rates/manifest.yaml#L1526-L1533) |
| EZOfficeInventory | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ezofficeinventory/manifest.yaml#L945-L954) |
| F5 BIG-IP | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/F5BigIpApi.credentials.ts#L28) |
| Factorial | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-factorial/manifest.yaml#L1507-L1510) |
| FastBill | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-fastbill/manifest.yaml#L216-L221) |
| Feishu | `app_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-feishu/manifest.yaml#L158-L165) |
| Fibery | `FIBERY_API_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/fibery/server.yaml#L20) |
| FileScan.io | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/FilescanApi.credentials.ts#L26) |
| Fillout | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-fillout/manifest.yaml#L160-L168) |
| Finage | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-finage/manifest.yaml#L520-L524) |
| Finnhub | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-finnhub/manifest.yaml#L438-L444) |
| Fireberry | `$auth.api_access_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/fireberry/fireberry.app.mjs#L78) |
| Firebolt | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-firebolt/source_firebolt/spec.json#L16-L20) |
| Firewalla | `FIREWALLA_MSP_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/firewalla-mcp-server/server.yaml#L23) |
| Fleetio | `account_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-fleetio/manifest.yaml#L1938-L1942) |
| Flexmail | `personal_access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-flexmail/manifest.yaml#L221-L229) |
| Flexport | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-flexport/manifest.yaml#L241-L244) |
| Float | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-float/manifest.yaml#L749-L755) |
| Flowlu | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-flowlu/manifest.yaml#L1434-L1440) |
| Formbricks | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-formbricks/manifest.yaml#L180-L188) |
| Form.io | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/FormIoApi.credentials.ts#L58) |
| Formstack | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/FormstackApi.credentials.ts#L13) |
| Fortinet FortiGate | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/FortiGateApi.credentials.ts#L22) |
| FreeAgent | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-free-agent-connector/manifest.yaml#L1691-L1695) |
| Freightview | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-freightview/manifest.yaml#L151-L155) |
| FreshBooks | `oauth_access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-freshbooks/manifest.yaml#L442-L449) |
| Freshcaller | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-freshcaller/source_freshcaller/manifest.yaml#L685-L691) |
| Freshchat | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-freshchat/manifest.yaml#L504-L508) |
| Freshsales (Freshworks CRM) | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/FreshworksCrmApi.credentials.ts#L18) |
| Freshservice | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/FreshserviceApi.credentials.ts#L13) |
| Front | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-front/manifest.yaml#L2047-L2050) |
| Fulcrum | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-fulcrum/manifest.yaml#L703-L709) |
| Gainsight PX | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-gainsight-px/manifest.yaml#L1789-L1792) |
| Genesys | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-genesys/source_genesys/spec.json#L16-L20) |
| GetResponse | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/GetResponseApi.credentials.ts#L18) |
| Ghost | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/GhostAdminApi.credentials.ts#L27) |
| Giphy | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-giphy/manifest.yaml#L327-L334) |
| GlassFrog | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-glassfrog/manifest.yaml#L1336-L1339) |
| Gleap | `$auth.secret_api_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/gleap/gleap.app.mjs#L116) |
| Glide | `$auth.secret_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/glide/glide.app.mjs#L40) |
| Glif | `GLIF_API_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/glif/server.yaml#L19) |
| GNews | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-gnews/manifest.yaml#L658-L663) |
| Goldcast | `access_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-goldcast/manifest.yaml#L3142-L3148) |
| GoLogin | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-gologin/manifest.yaml#L436-L440) |
| Gong | `accessKeySecret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/GongApi.credentials.ts#L33) |
| Goody | `$auth.automation_api_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/goody/goody.app.mjs#L66) |
| Gorgias | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-gorgias/manifest.yaml#L1163-L1168) |
| Gotify | `appApiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/GotifyApi.credentials.ts#L13) |
| Granola | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-granola/manifest.yaml#L320-L329) |
| Gravity Forms | `$auth.consumer_secret` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/gravity_forms/gravity_forms.app.mjs#L33) |
| Greenhouse | `credentials.access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-greenhouse/manifest.yaml#L2587-L2590) |
| greytHR | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-greythr/manifest.yaml#L485-L490) |
| Gridly | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-gridly/source_gridly/spec.yaml#L10-L13) |
| Grist | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/GristApi.credentials.ts#L13) |
| Gumroad | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/GumroadApi.credentials.ts#L13) |
| Guru | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-guru/manifest.yaml#L590-L595) |
| Gyazo | `GYAZO_ACCESS_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/gyazo/server.yaml#L18) |
| HaloPSA | `client_secret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/HaloPSAApi.credentials.ts#L52) |
| Harvest | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/HarvestApi.credentials.ts#L13) |
| Help Scout | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-help-scout/manifest.yaml#L482-L486) |
| HiBob | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-hibob/manifest.yaml#L216-L221) |
| HighLevel | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/HighLevelApi.credentials.ts#L18) |
| Home Assistant | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/HomeAssistantApi.credentials.ts#L31) |
| Hub Planner | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-hubplanner/manifest.yaml#L2181-L2186) |
| Humanitix | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-humanitix/manifest.yaml#L206-L209) |
| Humantic AI | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/HumanticAiApi.credentials.ts#L13) |
| Hummingbot | `HUMMINGBOT_API_PASSWORD` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/hummingbot-mcp/server.yaml#L22) |
| Husqvarna Automower | `HUSQVARNA_CLIENT_SECRET` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/husqvarna-automower/server.yaml#L19) |
| Hybrid Analysis | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/HybridAnalysisApi.credentials.ts#L21) |
| HypeAuditor | `auth_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-hypeauditor/manifest.yaml#L745-L751) |
| Hyperspell | `HYPERSPELL_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/hyperspell/server.yaml#L19) |
| Iaptic | `IAPTIC_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/iaptic/server.yaml#L19) |
| IBM QRadar | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/QRadarApi.credentials.ts#L21) |
| Illumina BaseSpace | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-illumina-basespace/manifest.yaml#L398-L405) |
| Imagga | `api_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-imagga/manifest.yaml#L308-L315) |
| Imperva WAF | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ImpervaWafApi.credentials.ts#L28) |
| inFlow Inventory | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-inflowinventory/manifest.yaml#L582-L586) |
| Infor Nexus | `secret_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-nexus-datasets/manifest.yaml#L80-L83) |
| Insightful | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-insightful/manifest.yaml#L422-L431) |
| Insightly | `token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-insightly/manifest.yaml#L9110-L9116) |
| Instatus | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-instatus/manifest.yaml#L1104-L1108) |
| Intruder | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-intruder/manifest.yaml#L698-L704) |
| Invoiced | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-invoiced/manifest.yaml#L674-L680) |
| Invoice Ninja | `apiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/InvoiceNinjaApi.credentials.ts#L26) |
| IP2WHOIS | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ip2whois/manifest.yaml#L603-L609) |
| Iterable | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/IterableApi.credentials.ts#L18) |
| JobNimbus | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-jobnimbus/manifest.yaml#L209-L218) |
| Jotform | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/JotFormApi.credentials.ts#L13) |
| Judge.me Reviews | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-judge-me-reviews/manifest.yaml#L96-L100) |
| Juniper Mist | `token` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MistApi.credentials.ts#L27) |
| JustCall | `api_key_2` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-justcall/manifest.yaml#L279-L283) |
| Katana | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-katana/manifest.yaml#L1013-L1019) |
| Keboola | `KBC_STORAGE_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/keboola-mcp/server.yaml#L21) |
| Keka | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-keka/manifest.yaml#L335-L340) |
| Kisi | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-kisi/manifest.yaml#L509-L511) |
| Kissmetrics | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-kissmetrics/manifest.yaml#L251-L256) |
| Kit (ConvertKit) | `apiSecret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ConvertKitApi.credentials.ts#L20) |
| Klarna | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-klarna/manifest.yaml#L447-L453) |
| KoboToolbox | `token` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/KoBoToolboxApi.credentials.ts#L25) |
| Kyriba | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-kyriba/source_kyriba/spec.json#L24-L28) |
| Langbase | `$auth.org_api_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/langbase/langbase.app.mjs#L49) |
| Lara Translate | `LARA_ACCESS_KEY_SECRET` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/lara/server.yaml#L20) |
| Leadfeeder | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-leadfeeder/manifest.yaml#L238-L242) |
| lemlist | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/LemlistApi.credentials.ts#L19) |
| Less Annoying CRM | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-less-annoying-crm/manifest.yaml#L403-L411) |
| Lever | `credentials.refresh_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-lever-hiring/manifest.yaml#L2556-L2560) |
| Lightspeed Retail | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-lightspeed-retail/manifest.yaml#L951-L957) |
| Lingvanex | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/LingvaNexApi.credentials.ts#L13) |
| Linnworks | `application_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-linnworks/source_linnworks/spec.json#L15-L19) |
| Lokalise | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-lokalise/manifest.yaml#L213-L220) |
| LoneScale | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/LoneScaleApi.credentials.ts#L18) |
| Luma | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-luma/manifest.yaml#L135-L141) |
| Mailcheck | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MailcheckApi.credentials.ts#L13) |
| MailerLite | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MailerLiteApi.credentials.ts#L19) |
| Mailosaur | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-mailosaur/manifest.yaml#L119-L125) |
| Mailtrap | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-mailtrap/manifest.yaml#L342-L348) |
| Malcore | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MalcoreApi.credentials.ts#L26) |
| Mantle | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-mantle/manifest.yaml#L149-L153) |
| Marketo | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-marketo/source_marketo/spec.json#L25-L30) |
| marketstack | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MarketstackApi.credentials.ts#L13) |
| Mattermost | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MattermostApi.credentials.ts#L18) |
| Mautic | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MauticApi.credentials.ts#L31) |
| Medium | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MediumApi.credentials.ts#L13) |
| Mendeley | `client_refresh_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-mendeley/manifest.yaml#L624-L632) |
| Mention | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-mention/manifest.yaml#L489-L493) |
| Mercado Libre | `MERCADO_LIBRE_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/mercado-libre/server.yaml#L22) |
| Merge | `account_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-merge/manifest.yaml#L585-L592) |
| Metricool | `user_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-metricool/manifest.yaml#L1644-L1652) |
| Microsoft SQL Server | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MicrosoftSql.credentials.ts#L31) |
| Mindee | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MindeeApi.credentials.ts#L19) |
| MISP | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MispApi.credentials.ts#L18) |
| Missive | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-missive/manifest.yaml#L473-L477) |
| Mixmax | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-mixmax/manifest.yaml#L1217-L1221) |
| MNTN | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-mntn/manifest.yaml#L1259-L1263) |
| Mocean | `mocean-api-secret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MoceanApi.credentials.ts#L23) |
| Monica CRM | `apiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MonicaCrmApi.credentials.ts#L41) |
| MSG91 | `authkey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/Msg91Api.credentials.ts#L14) |
| My Hours | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-my-hours/manifest.yaml#L1107-L1111) |
| MySQL | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/MySql.credentials.ts#L33) |
| Nango | `$auth.nango_secret_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/nango/nango.app.mjs#L67) |
| NASA APIs | `api_key` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/NasaApi.credentials.ts#L18) |
| Nasdaq Data Link | `NASDAQ_DATA_LINK_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/nasdaq-data-link/server.yaml#L21) |
| Navan | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-navan/manifest.yaml#L106-L110) |
| ncScale | `$auth.logs_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/ncscale/ncscale.app.mjs#L11) |
| Needle | `NEEDLE_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/needle-mcp/server.yaml#L24) |
| NetScaler ADC | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/NetscalerAdcApi.credentials.ts#L32) |
| NetSuite | `token_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-netsuite/source_netsuite/spec.yaml#L39-L44) |
| NewsAPI | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-news-api/manifest.yaml#L441-L444) |
| NewsData.io | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-newsdata-io/manifest.yaml#L170-L173) |
| Nexio | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-nexiopay/manifest.yaml#L290-L298) |
| Nextcloud | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/NextCloudApi.credentials.ts#L32) |
| NinjaOne | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ninjaone-rmm/manifest.yaml#L349-L353) |
| NocoDB | `apiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/NocoDb.credentials.ts#L13) |
| noCRM.io | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-nocrm/manifest.yaml#L381-L389) |
| Northpass LMS | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-northpass-lms/manifest.yaml#L2586-L2590) |
| Nutshell | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-nutshell/manifest.yaml#L698-L703) |
| OANDA | `$auth.personal_token` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/oanda/oanda.app.mjs#L71) |
| Omi | `OMI_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/omi/server.yaml#L20) |
| Omnisend | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-omnisend/manifest.yaml#L211-L216) |
| OnceHub | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-oncehub/manifest.yaml#L322-L330) |
| OnePageCRM | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-onepagecrm/manifest.yaml#L789-L795) |
| One Simple API | `apiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/OneSimpleApi.credentials.ts#L13) |
| Onfleet | `signingSecret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/OnfleetApi.credentials.ts#L20) |
| ONLYOFFICE DocSpace | `DOCSPACE_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/onlyoffice-docspace/server.yaml#L21) |
| OpenAQ | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-openaq/manifest.yaml#L665-L669) |
| OpenCTI | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/OpenCTIApi.credentials.ts#L21) |
| openFDA | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-openfda/manifest.yaml#L308-L316) |
| Opine | `OPINE_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/opine-mcp-server/server.yaml#L20) |
| Opinion Stage | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-opinion-stage/manifest.yaml#L162-L165) |
| OPUSWatch | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-opuswatch/manifest.yaml#L467-L471) |
| Oracle Database | `ORACLE_PASSWORD` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/oracle/server.yaml#L22) |
| Orb | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-orb/manifest.yaml#L3312-L3316) |
| Oura | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/OuraApi.credentials.ts#L18) |
| Outbrain Amplify | `credentials.access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-outbrain-amplify/source_outbrain_amplify/spec.yaml#L24-L27) |
| Outlook | `refresh_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-outlook/manifest.yaml#L559-L564) |
| Outreach | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-outreach/manifest.yaml#L1906-L1912) |
| Outseta | `$auth.api_secret` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/outseta/outseta.app.mjs#L82) |
| Oveit | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-oveit/manifest.yaml#L155-L160) |
| Oxylabs | `OXYLABS_PASSWORD` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/oxylabs/server.yaml#L20) |
| Pabbly Subscriptions Billing | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-pabbly-subscriptions-billing/manifest.yaml#L649-L654) |
| PandaDoc | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-pandadoc/manifest.yaml#L573-L581) |
| Paperform | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-paperform/manifest.yaml#L255-L263) |
| Papersign | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-papersign/manifest.yaml#L152-L160) |
| Partnerize | `user_api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-partnerize/manifest.yaml#L458-L466) |
| PartnerStack | `private_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-partnerstack/manifest.yaml#L387-L391) |
| PayFit | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-payfit/manifest.yaml#L90-L94) |
| Peekalink | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/PeekalinkApi.credentials.ts#L18) |
| Pendo | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-pendo/manifest.yaml#L7207-L7210) |
| Pennylane | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-pennylane/manifest.yaml#L497-L501) |
| PersistIQ | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-persistiq/manifest.yaml#L626-L632) |
| Pexels | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-pexels-api/manifest.yaml#L1872-L1875) |
| PhantomBuster | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/PhantombusterApi.credentials.ts#L18) |
| Phyllo | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-phyllo/manifest.yaml#L409-L417) |
| Pica | `PICA_SECRET` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/pica/server.yaml#L23) |
| Picqer | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-picqer/manifest.yaml#L801-L805) |
| Pipeliner | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-pipeliner/manifest.yaml#L934-L939) |
| Planhat | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-planhat/manifest.yaml#L644-L651) |
| Plausible | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-plausible/manifest.yaml#L154-L157) |
| Plugged.in Proxy | `PLUGGEDIN_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/pluggedin-mcp-proxy/server.yaml#L23) |
| Polar Signals | `POLAR_SIGNALS_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/polar-signals/server.yaml#L22) |
| Polygon.io | `apiKey` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-polygon-stock-api/manifest.yaml#L215-L220) |
| PomoDash | `POMODASH_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/pomodash/server.yaml#L28) |
| Poplar | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-poplar/manifest.yaml#L245-L254) |
| PostgreSQL | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/Postgres.credentials.ts#L33) |
| PrestaShop | `access_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-prestashop/manifest.yaml#L2453-L2461) |
| Pretix | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-pretix/manifest.yaml#L1309-L1317) |
| Primetric | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-primetric/manifest.yaml#L3638-L3645) |
| Printify | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-printify/manifest.yaml#L222-L229) |
| Productboard | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-productboard/manifest.yaml#L816-L825) |
| Productive | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-productive/manifest.yaml#L2782-L2786) |
| ProfitWell | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ProfitWellApi.credentials.ts#L13) |
| Pushcut | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/PushcutApi.credentials.ts#L13) |
| Pushover | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/PushoverApi.credentials.ts#L19) |
| Pylon | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-pylon/manifest.yaml#L941-L952) |
| Qonto | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-qonto/manifest.yaml#L148-L156) |
| Qualaroo | `token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-qualaroo/manifest.yaml#L142-L149) |
| Qualtrics | `credentials.api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-qualtrics/manifest.yaml#L329-L333) |
| Qualys | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/QualysApi.credentials.ts#L28) |
| QuestDB | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/QuestDb.credentials.ts#L31) |
| Quickbase | `userToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/QuickBaseApi.credentials.ts#L21) |
| RabbitMQ | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/RabbitMQ.credentials.ts#L33) |
| Rapid7 InsightVM | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/Rapid7InsightVmApi.credentials.ts#L36) |
| RD Station | `authorization.refresh_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-rd-station-marketing/manifest.yaml#L2597-L2601) |
| Recharge | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-recharge/manifest.yaml#L443-L448) |
| Recorded Future | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/RecordedFutureApi.credentials.ts#L24) |
| Recruitee | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-recruitee/manifest.yaml#L760-L763) |
| Ref | `REF_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/ref/server.yaml#L20) |
| ReferralHero | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-referralhero/manifest.yaml#L185-L190) |
| RentCast | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-rentcast/manifest.yaml#L298-L302) |
| RepairShopr | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-repairshopr/manifest.yaml#L489-L493) |
| Reply.io | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-reply-io/manifest.yaml#L706-L709) |
| Reprise | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-reprise/manifest.yaml#L938-L947) |
| Retail Express by Maropost | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-retailexpress-by-maropost/manifest.yaml#L2684-L2688) |
| Retently | `credentials.api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-retently/manifest.yaml#L273-L280) |
| Rev | `$auth.client_api_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/rev/rev.app.mjs#L86) |
| Revolut Merchant | `secret_api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-revolut-merchant/manifest.yaml#L172-L180) |
| RingCentral | `auth_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ringcentral/manifest.yaml#L2222-L2228) |
| RISKEN | `RISKEN_ACCESS_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/risken/server.yaml#L22) |
| Rocket.Chat | `authKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/RocketchatApi.credentials.ts#L24) |
| Rocketlane | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-rocketlane/manifest.yaml#L415-L423) |
| Ruddr | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ruddr/manifest.yaml#L513-L521) |
| Rumble | `$auth.live_streaming_api_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/rumble/rumble.app.mjs#L21) |
| Rundeck | `token` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/RundeckApi.credentials.ts#L25) |
| SafetyCulture | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-safetyculture/manifest.yaml#L420-L424) |
| Sage HR | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-sage-hr/manifest.yaml#L423-L428) |
| Salesflare | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-salesflare/manifest.yaml#L370-L375) |
| Salesloft | `credentials.access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-salesloft/manifest.yaml#L1697-L1700) |
| Salesmate | `sessionToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/SalesmateApi.credentials.ts#L13) |
| SAP Fieldglass | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-sap-fieldglass/manifest.yaml#L601-L604) |
| SavvyCal | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-savvycal/manifest.yaml#L127-L135) |
| ScrapeGraphAI | `SGAI_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/scrapegraph/server.yaml#L18) |
| Scrapezy | `SCRAPEZY_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/scrapezy/server.yaml#L19) |
| SeaTable | `token` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/SeaTableApi.credentials.ts#L57) |
| Secoda | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-secoda/manifest.yaml#L493-L496) |
| SecurityScorecard | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/SecurityScorecardApi.credentials.ts#L13) |
| Sekoia.io | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/SekoiaApi.credentials.ts#L21) |
| SendOwl | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-sendowl/manifest.yaml#L218-L224) |
| SendPulse | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-sendpulse/manifest.yaml#L228-L233) |
| Sendspark | `$auth.api_secret_key` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/sendspark/sendspark.app.mjs#L30) |
| Sendy | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/SendyApi.credentials.ts#L20) |
| Senseforce | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-senseforce/manifest.yaml#L197-L204) |
| Serpstat | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-serpstat/manifest.yaml#L1100-L1103) |
| seven.io | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/Sms77Api.credentials.ts#L19) |
| Sharetribe | `oauth_access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-sharetribe/manifest.yaml#L520-L526) |
| Shift4 | `$auth.api_key_secret` | [Pipedream](https://github.com/PipedreamHQ/pipedream/blob/0241cc942c3ae807a6383fe31b340bf2d46268e6/components/shift4/shift4.app.mjs#L100) |
| Shiftbase | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-shiftbase/manifest.yaml#L1443-L1447) |
| ShipStation | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-shipstation/manifest.yaml#L611-L616) |
| ShopWired | `api_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-shopwired/manifest.yaml#L784-L792) |
| Shortcut | `api_key_2` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-shortcut/manifest.yaml#L1248-L1252) |
| Short.io | `SHORT_IO_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/short-io/server.yaml#L22) |
| Shuffle | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ShufflerApi.credentials.ts#L27) |
| Shutterstock | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-shutterstock/manifest.yaml#L397-L405) |
| Sigma Computing | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-sigma-computing/manifest.yaml#L353-L360) |
| SIGNL4 | `teamSecret` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/Signl4Api.credentials.ts#L13) |
| SignNow | `auth_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-signnow/manifest.yaml#L734-L742) |
| SimFin | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-simfin/manifest.yaml#L268-L272) |
| Simplecast | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-simplecast/manifest.yaml#L296-L304) |
| Simplesat | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-simplesat/manifest.yaml#L199-L204) |
| Smaily | `api_password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-smaily/manifest.yaml#L808-L814) |
| SmartReach | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-smartreach/manifest.yaml#L97-L100) |
| Smartsheet | `credentials.access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-smartsheets/source_smartsheets/spec.json#L66-L70) |
| Smartwaiver | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-smartwaiver/manifest.yaml#L193-L200) |
| smsmode | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-smsmode-sms/manifest.yaml#L316-L326) |
| Snapchat Marketing | `refresh_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-snapchat-marketing/manifest.yaml#L5012-L5017) |
| SolarWinds Observability | `apiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/SolarWindsObservabilityApi.credentials.ts#L37) |
| SolarWinds Service Desk | `api_key_2` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-solarwinds-service-desk/manifest.yaml#L1347-L1354) |
| SpotlerCRM | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-spotlercrm/manifest.yaml#L383-L392) |
| Sprout Social | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-sprout-social/manifest.yaml#L2226-L2229) |
| Squarespace | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-squarespace/manifest.yaml#L280-L288) |
| Stackby | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/StackbyApi.credentials.ts#L13) |
| StackGen | `STACKGEN_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/stackgen/server.yaml#L24) |
| Stigg | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-stigg/manifest.yaml#L147-L152) |
| StockData | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-stockdata/manifest.yaml#L284-L288) |
| StrangeBee Cortex | `cortexApiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/CortexApi.credentials.ts#L18) |
| Strapi | `apiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/StrapiTokenApi.credentials.ts#L18) |
| Strava | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-strava/manifest.yaml#L147-L151) |
| Supadata | `SUPADATA_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/supadata/server.yaml#L24) |
| SurveyCTO | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-surveycto/source_surveycto/spec.yaml#L22-L26) |
| SurveyMonkey | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/SurveyMonkeyApi.credentials.ts#L13) |
| SurveySparrow | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-survey-sparrow/manifest.yaml#L1473-L1479) |
| Survicate | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-survicate/manifest.yaml#L314-L318) |
| Suzieq | `SUZIEQ_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/suzieq/server.yaml#L19) |
| SyncroMSP | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/SyncroMspApi.credentials.ts#L13) |
| Sysdig | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/SysdigApi.credentials.ts#L21) |
| systeme.io | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-systeme/manifest.yaml#L231-L235) |
| Taboola | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-taboola/manifest.yaml#L244-L248) |
| Taiga | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/TaigaApi.credentials.ts#L19) |
| Tapfiliate | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/TapfiliateApi.credentials.ts#L13) |
| Teamwork | `TW_MCP_BEARER_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/teamwork/server.yaml#L22) |
| Tembo | `TEMBO_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/tembo/server.yaml#L18) |
| Tempo | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-tempo/manifest.yaml#L813-L819) |
| Temporal | `TEMPORAL_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/temporal/server.yaml#L22) |
| Testkube | `TK_ACCESS_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/testkube/server.yaml#L33) |
| TestRail | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-testrail/manifest.yaml#L1071-L1076) |
| The Guardian | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-the-guardian-api/manifest.yaml#L131-L138) |
| TheHive | `ApiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/TheHiveProjectApi.credentials.ts#L18) |
| The New York Times | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-nytimes/manifest.yaml#L1770-L1774) |
| ThingsBoard | `THINGSBOARD_PASSWORD` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/thingsboard/server.yaml#L31) |
| Thinkific | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-thinkific/manifest.yaml#L485-L491) |
| Thrive Learning | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-thrive-learning/manifest.yaml#L179-L183) |
| Ticketmaster | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ticketmaster/manifest.yaml#L284-L287) |
| Ticket Tailor | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-tickettailor/manifest.yaml#L432-L438) |
| TickTick | `authorization.client_access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-ticktick/manifest.yaml#L757-L763) |
| Timely | `bearer_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-timely/manifest.yaml#L268-L273) |
| tinyEmail | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-tinyemail/manifest.yaml#L163-L167) |
| TMDb | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-tmdb/manifest.yaml#L19816-L19820) |
| Todoist | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/TodoistApi.credentials.ts#L17) |
| Toggl Track | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/TogglApi.credentials.ts#L24) |
| Track PMS | `api_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-track-pms/manifest.yaml#L7209-L7214) |
| Trellix ePolicy Orchestrator | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/TrellixEpoApi.credentials.ts#L29) |
| Tremendous | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-tremendous/manifest.yaml#L316-L325) |
| Triple Whale | `TRIPLEWHALE_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/triplewhale/server.yaml#L19) |
| Trustpilot | `credentials.access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-trustpilot/manifest.yaml#L258-L262) |
| Twake | `privateApiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/TwakeServerApi.credentials.ts#L33) |
| Twelve Data | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-twelve-data/manifest.yaml#L799-L803) |
| Tyntec SMS | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-tyntec-sms/manifest.yaml#L903-L906) |
| Unleashed Software | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/UnleashedSoftwareApi.credentials.ts#L19) |
| UpLead | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/UpleadApi.credentials.ts#L13) |
| UpPromote | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-uppromote/manifest.yaml#L162-L170) |
| uProc | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/UProcApi.credentials.ts#L26) |
| Uptick | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-uptick/manifest.yaml#L186-L191) |
| urlscan.io | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/UrlScanIoApi.credentials.ts#L18) |
| US Census | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-us-census/manifest.yaml#L119-L125) |
| UserVoice | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-uservoice/manifest.yaml#L1688-L1692) |
| Vantage | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-vantage/manifest.yaml#L500-L506) |
| Veeqo | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-veeqo/manifest.yaml#L446-L450) |
| Venafi TLS Protect | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/VenafiTlsProtectCloudApi.credentials.ts#L34) |
| Vero | `authToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/VeroApi.credentials.ts#L13) |
| Vertica | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/VerticaApi.credentials.ts#L40) |
| VeyraX | `VEYRAX_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/veyrax/server.yaml#L19) |
| VictoriaMetrics | `VM_INSTANCE_BEARER_TOKEN` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/victoriametrics/server.yaml#L26) |
| Vitally | `secret_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-vitally/manifest.yaml#L294-L299) |
| VWO | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-vwo/manifest.yaml#L606-L610) |
| Watchmode | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-watchmode/manifest.yaml#L330-L337) |
| Wekan | `password` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/WekanApi.credentials.ts#L27) |
| When I Work | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-when-i-work/manifest.yaml#L501-L505) |
| WolframAlpha | `WOLFRAM_API_KEY` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/wolfram-alpha/server.yaml#L19) |
| Workable | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/WorkableApi.credentials.ts#L24) |
| WorkflowMax | `client_secret` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-workflowmax/manifest.yaml#L1096-L1101) |
| WorkRamp | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-workramp/manifest.yaml#L857-L860) |
| Wrike | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-wrike/manifest.yaml#L1331-L1338) |
| Wufoo | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/WufooApi.credentials.ts#L18) |
| Xsolla | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-xsolla/manifest.yaml#L249-L259) |
| Yandex Metrica | `auth_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-yandex-metrica/source_yandex_metrica/spec.yaml#L12-L16) |
| Yotpo | `access_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-yotpo/manifest.yaml#L214-L221) |
| You Need A Budget (YNAB) | `api_key` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-you-need-a-budget-ynab/manifest.yaml#L241-L245) |
| Younium | `password` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-younium/manifest.yaml#L6216-L6220) |
| Zabbix | `apiToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ZabbixApi.credentials.ts#L34) |
| Zammad | `accessToken` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ZammadTokenAuthApi.credentials.ts#L21) |
| ZapSign | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-zapsign/manifest.yaml#L161-L171) |
| Zenefits | `token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-zenefits/manifest.yaml#L1715-L1721) |
| Zenloop | `api_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-zenloop/source_zenloop/spec.json#L9-L12) |
| Zerodha Kite Connect | `KITE_API_SECRET` | [Docker MCP](https://github.com/docker/mcp-registry/blob/7acac061940d9b3d6bbfc7dd26b1e9c2ee17b15c/servers/zerodha-kite/server.yaml#L22) |
| Zonka Feedback | `auth_token` | [Airbyte](https://github.com/airbytehq/airbyte/blob/ab668d2438f7cbf1a170860bb70e6c143c0c05ff/airbyte-integrations/connectors/source-zonka-feedback/manifest.yaml#L343-L351) |
| Zscaler ZIA | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ZscalerZiaApi.credentials.ts#L63) |
| Zulip | `apiKey` | [n8n](https://github.com/n8n-io/n8n/blob/62e63f5cf7206c79f08f8b34a0fbfaa84bf0d660/packages/nodes-base/credentials/ZulipApi.credentials.ts#L28) |
