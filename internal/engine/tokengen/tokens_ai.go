package tokengen

// AI model providers and tools.
var aiTokens = []*token{
	// https://www.alibabacloud.com/blog/603550
	{id: "alibaba-model-studio-key", pattern: `sk-(?:sp-|ws[.-])[A-Za-z0-9._-]{19,}[A-Za-z0-9_-]`, ending: true},
	// https://ampcode.com/manual/sdk
	{id: "amp-access-token", pattern: `sgamp_[A-Za-z0-9_-]{24,}`},
	// https://docs.anthropic.com/en/api/getting-started
	{id: "anthropic-key", pattern: `sk-ant-[A-Za-z0-9_-]{24,}`, ending: true},
	// https://docs.apertis.ai/authentication/api-keys/
	{id: "apertis-key", pattern: `sk-(?:sub_|org_)?apx_[A-Za-z0-9]{46}`, ending: true},
	// https://docs.apify.com/llms-full.txt
	{id: "apify-token", pattern: `apify_(?:api|proxy)_[A-Za-z0-9]{30,}`},
	// https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys.html
	{id: "aws-bedrock-key", pattern: `ABSK[A-Za-z0-9+/]{100,}={0,2}`},
	// https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys-how.html
	{id: "aws-bedrock-short-term-key", pattern: `bedrock-api-key-[A-Za-z0-9+/_-]{40,}={0,2}`},
	// https://intl.cloud.baidu.com/doc/qianfan/index.html
	{id: "baidu-qianfan-key", pattern: `bce-v3/ALTAK-[A-Za-z0-9]{10,}/[A-Za-z0-9]{20,}`},
	// https://docs.baseten.co/organization/api-keys
	{id: "baseten-key", pattern: `b10_[A-Za-z0-9]{8}\.[A-Za-z0-9]{32}`},
	// https://docs.bfl.ai/
	{id: "bfl-api-key", pattern: `bfl_[A-Za-z0-9]{20,}`, mixed: true},
	// https://docs.getbifrost.ai/llms-full.txt
	{id: "bifrost-virtual-key", pattern: `sk-bf-[A-Za-z0-9_-]{24,}`, ending: true},
	// https://docs.blaxel.ai/Security/Access-tokens
	{id: "blaxel-key", pattern: `bl_[a-z0-9]{32}`, common: true},
	// https://www.braintrust.dev/docs/admin/organizations
	{id: "braintrust-service-token", pattern: `bt-st-[A-Za-z0-9]{20,}`, ending: true},
	// https://docs.browserbase.com/integrations/agent-browser/quickstart
	{id: "browserbase-key", pattern: `bb_live_[A-Za-z0-9_-]{20,}`},
	// https://docs.cartesia.ai/api-reference/overview
	{id: "cartesia-key", pattern: `sk_car_[A-Za-z0-9_-]{20,}`},
	// https://inference-docs.cerebras.ai/api-reference/authentication
	{id: "cerebras-key", pattern: `csk-[A-Za-z0-9]{32,}`},
	// https://docs.cohere.com/reference/about
	{id: "cohere-key", pattern: `co_[A-Za-z0-9]{40}`, common: true},
	// https://docs.composio.dev/api-reference/authentication
	{id: "composio-key", pattern: `ak_[A-Za-z0-9]{20}`, common: true},
	// https://docs.cursor.com/account/teams/admin-api
	{id: "cursor-key", pattern: `crsr_[A-Za-z0-9_-]{20,}`},
	// https://www.daytona.io/docs/en/api-keys/
	{id: "daytona-key", pattern: `dtn_[0-9a-f]{64}`},
	// https://docs.dravenai.lat/generating-api-key
	{id: "draven-key", pattern: `sk-drv-[0-9a-fA-F]{64}`, ending: true},
	// https://e2b.dev/docs/api-key
	{id: "e2b-key", pattern: `e2b_[0-9a-f]{40}`},
	// https://elevenlabs.io/docs/api-reference/authentication
	{id: "elevenlabs-key", pattern: `sk_[0-9a-fA-F]{48}`, common: true},
	// https://docs.firecrawl.dev/introduction#authentication
	{id: "firecrawl-key", pattern: `fc-[0-9a-f]{32}`, common: true},
	// https://docs.fireworks.ai/getting-started/quickstart
	{id: "fireworks-key", pattern: `fw_[A-Za-z0-9]{24,48}`, common: true},
	// https://ai.google.dev/gemini-api/docs/api-key
	{id: "google-gemini-key", pattern: `AQ\.Ab8RN6[A-Za-z0-9_-]{44}`},
	// https://console.groq.com/docs/quickstart
	{id: "groq-key", pattern: `gsk_[A-Za-z0-9]{48,}`},
	// https://ai.hackclub.com
	{id: "hackclub-ai-key", pattern: `sk-hc-v1-[A-Za-z0-9_-]{20,}`, ending: true},
	// https://raw.githubusercontent.com/Helicone/helicone/main/valhalla/jawn/src/managers/apiKeys/KeyManager.ts
	{id: "helicone-key", pattern: `sk-helicone-(?:[a-z]{2,5}-){0,2}[a-z0-9]{7}-[a-z0-9]{7}-[a-z0-9]{7}-[a-z0-9]{7}(?:-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})?`, exact: true},
	// https://huggingface.co/docs/hub/security-tokens
	{id: "huggingface-org-token", pattern: `api_org_[A-Za-z0-9]{34,}`},
	// https://huggingface.co/docs/hub/security-tokens
	{id: "huggingface-token", pattern: `hf_[A-Za-z0-9]{34,}`, common: true},
	// https://jina.ai/api-dashboard/key-manager
	{id: "jina-key", pattern: `jina_[A-Za-z0-9_-]{60,}`},
	// https://www.kimi.com/code/docs/en/third-party-tools/codex.html
	{id: "kimi-code-key", pattern: `sk-kimi-[A-Za-z0-9_-]{20,}`},
	// https://docs.labelbox.com/reference/create-api-key
	{id: "labelbox-key", pattern: `(?:lbx|rma)_[A-Za-z0-9_-]{43}`},
	// https://langfuse.com/docs/api-and-data-platform/features/public-api#authentication
	{id: "langfuse-secret-key", pattern: `sk-lf-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`},
	// https://docs.smith.langchain.com/administration/how_to_guides/organization_management/create_account_api_key
	{id: "langsmith-key", pattern: `lsv2_(?:pt|sk)_[A-Za-z0-9]{32,}(?:_[A-Za-z0-9]+)*`},
	// https://developers.llamaindex.ai/llamaparse/general/api_key/
	{id: "llamacloud-key", pattern: `llx-[A-Za-z0-9]{44,}`},
	// https://docs.lovable.dev/api-reference/introduction.md
	{id: "lovable-api-key", pattern: `lov_[A-Za-z0-9_-]{24,}`, ending: true},
	// https://docs.mem0.ai/api-reference#authentication
	{id: "mem0-key", pattern: `m0-[A-Za-z0-9]{24,64}`, common: true},
	// https://www.minimaxi.com/document/guides/chat-model/V2
	{id: "minimax-key", pattern: `sk-api-[A-Za-z0-9_-]{100,}`},
	// https://docs.modelsite.ai/en/docs/quickstart/api-key
	{id: "modelsite-key", pattern: `sk-ms-[0-9a-fA-F]{64}`, ending: true},
	// https://docs.api.nvidia.com/nim/reference/llm-apis
	{id: "nvidia-key", pattern: `nvapi-[A-Za-z0-9_-]{60,}`},
	// https://platform.openai.com/docs/api-reference/authentication
	{id: "openai-key", pattern: `sk-(?:(?:proj|svcacct|admin|service|None)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9_-]{1,100}T3BlbkFJ[A-Za-z0-9_-]{16,})`, ending: true},
	{id: "openai-legacy-key", pattern: `sk-[A-Za-z0-9]{20,}`, common: true},
	// https://openrouter.ai/docs/api-reference/authentication
	{id: "openrouter-key", pattern: `sk-or-v1-[0-9a-fA-F]{64}`},
	// https://docs.perplexity.ai/getting-started/quickstart
	{id: "perplexity-key", pattern: `pplx-[A-Za-z0-9]{40,}`},
	// https://docs.pinecone.io/guides/projects/manage-api-keys
	{id: "pinecone-key", pattern: `(?:pcsk|pckey)_[A-Za-z0-9]{5,}_[A-Za-z0-9]{32,}`},
	// https://replicate.com/docs/reference/http#authentication
	{id: "replicate-token", pattern: `r8_[A-Za-z0-9]{37,}`},
	// https://docs.retellai.com/accounts/manage-api-keys
	{id: "retell-key", pattern: `key_[0-9a-f]{28}`, common: true},
	// https://docs.runpod.io/get-started/api-keys
	{id: "runpod-key", pattern: `rpa_[A-Z0-9]{40}[A-Za-z0-9]{6}`},
	// https://docs.dev.runwayml.com/
	{id: "runway-api-key", pattern: `key_[0-9a-f]{128}`, common: true, ending: true},
	// https://docs.steel.dev/
	{id: "steel-api-key", pattern: `ste-[A-Za-z0-9]{20,}`, mixed: true},
	// https://docs.tavily.com/documentation/quickstart
	{id: "tavily-key", pattern: `tvly-(?:(?:dev|prod)-|[A-Za-z0-9]{6}-)?[A-Za-z0-9]{24,}`},
	// https://docs.teroatlas.ai/authentication/api-keys/
	{id: "teroai-key", pattern: `tero_[0-9a-fA-F]{64}`},
	// https://docs.together.ai/docs/authentication
	{id: "together-key", pattern: `tgp_v1_[A-Za-z0-9_-]{43,}`},
	// https://tokenskiff.com/en/docs/quickstart
	{id: "tokenskiff-key", pattern: `sk-gpushare-[0-9a-fA-F]{64}`, ending: true},
	// https://vercel.com/docs/ai-gateway/authentication
	{id: "vercel-ai-gateway-key", pattern: `vck_[A-Za-z0-9_-]{24,}`},
	// https://www.mongodb.com/docs/voyageai/management/api-keys/
	{id: "voyage-atlas-key", pattern: `al-[A-Za-z0-9_-]{40,}`, mixed: true},
	// https://docs.voyageai.com/docs/api-key-and-installation
	{id: "voyage-key", pattern: `pa-[A-Za-z0-9_-]{43}`, mixed: true},
	// https://docs.wandb.ai/guides/track/environment-variables
	{id: "wandb-key", pattern: `wandb_v1_[A-Za-z0-9_]{77,}`},
	// https://docs.x.ai/docs/overview
	{id: "xai-key", pattern: `xai-(?:token-)?[A-Za-z0-9]{40,}`},
}
