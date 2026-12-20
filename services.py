"""Where to turn off each kind of key, and where to look at the spending.

Links are checked against each service's own documentation (see LINKS_CHECKED).
"order" sorts the report: money-burning AI and cloud keys first.
"""

LINKS_CHECKED = "2026-12-20"

SERVICES = {
    "alibaba-modelstudio": {
        "order": 1, "name": "Alibaba Cloud Model Studio (Qwen / DashScope)",
        "revoke": "https://modelstudio.console.alibabacloud.com/ap-southeast-1/settings/api-key (China region: https://bailian.console.aliyun.com/cn-beijing/settings/api-key). Keys are per region; deleting is immediate",
        "billing": "https://usercenter2-intl.aliyun.com/billing/",
        "note": "keys from the China region live at https://bailian.console.aliyun.com/",
    },
    "deepseek": {
        "order": 2, "name": "DeepSeek",
        "revoke": "https://platform.deepseek.com/api_keys",
        "billing": "https://platform.deepseek.com/usage",
    },
    "openai": {
        "order": 3, "name": "OpenAI",
        "revoke": "https://platform.openai.com/api-keys",
        "billing": "https://platform.openai.com/usage",
        "note": "set a budget at https://platform.openai.com/settings/organization/limits",
    },
    "anthropic": {
        "order": 4, "name": "Anthropic (Claude)",
        "revoke": "https://platform.claude.com/ → API keys → delete the key",
        "billing": "https://platform.claude.com/spending/api-usage (limits: https://platform.claude.com/spending/spend-limits)",
        "note": "spend limits: https://console.anthropic.com/settings/limits",
    },
    "google": {
        "order": 5, "name": "Google API key (may include Gemini)",
        "revoke": "https://console.cloud.google.com/apis/credentials (or https://aistudio.google.com/apikey for Gemini keys)",
        "billing": "https://aistudio.google.com/usage and https://console.cloud.google.com/billing",
        "note": "an old Maps or Firebase key can gain Gemini access when the Gemini API is enabled in the same project",
    },
    "google-service-account": {
        "order": 6, "name": "Google Cloud service account key (JSON)",
        "revoke": "https://console.cloud.google.com/iam-admin/serviceaccounts → the account → Keys → delete the key with this id",
        "billing": "https://aistudio.google.com/usage and https://console.cloud.google.com/billing",
    },
    "aws": {
        "order": 7, "name": "AWS access key",
        "revoke": "https://console.aws.amazon.com/iam/ → Users → the user → Security credentials → deactivate the key, then delete it",
        "billing": "https://console.aws.amazon.com/billing/home",
        "note": "also check every region for EC2 instances you did not start",
    },
    "alibaba-accesskey": {
        "order": 8, "name": "Alibaba Cloud AccessKey",
        "revoke": "https://ram.console.alibabacloud.com/ → Users → the user → Credential → disable the AccessKey, then delete it",
        "billing": "https://usercenter2-intl.aliyun.com/billing/",
    },
    "xiaomi-mimo": {
        "order": 9, "name": "Xiaomi MiMo",
        "revoke": "https://mimo.mi.com/platform/console/api-keys",
        "billing": "https://mimo.mi.com/platform/console/usage",
    },
    "moonshot": {
        "order": 10, "name": "Moonshot AI (Kimi)",
        "revoke": "https://platform.kimi.ai/console/api-keys (keys from the China platform are managed there separately)",
    },
    "openrouter": {
        "order": 11, "name": "OpenRouter",
        "revoke": "https://openrouter.ai/settings/keys",
        "billing": "https://openrouter.ai/activity",
        "note": "each key can have its own credit limit",
    },
    "groq": {"order": 12, "name": "Groq", "revoke": "https://console.groq.com/keys", "billing": "Settings → Billing → Limits (https://console.groq.com/docs/spend-limits)"},
    "xai": {"order": 13, "name": "xAI (Grok)", "revoke": "https://console.x.ai/ → API Keys"},
    "replicate": {"order": 14, "name": "Replicate", "revoke": "https://replicate.com/account/api-tokens"},
    "huggingface": {"order": 15, "name": "Hugging Face", "revoke": "https://huggingface.co/settings/tokens"},
    "supabase": {
        "order": 16, "name": "Supabase secret / service_role key",
        "revoke": "https://supabase.com/dashboard/project/_/settings/api-keys/ → → roll or delete the secret key (old JWT keys: rotate the JWT secret)",
        "note": "this key bypasses Row Level Security: treat the database as exposed",
    },
    "stripe": {
        "order": 17, "name": "Stripe",
        "revoke": "https://dashboard.stripe.com/apikeys → roll the key (webhook secrets: Developers → Webhooks → roll secret)",
        "billing": "https://dashboard.stripe.com/payments",
    },
    "sendgrid": {"order": 18, "name": "SendGrid", "revoke": "https://app.sendgrid.com/settings/api_keys"},
    "twilio": {
        "order": 19, "name": "Twilio",
        "revoke": "https://console.twilio.com/ → Account → API keys & tokens (auth token: request a secondary token and promote it)",
        "billing": "https://console.twilio.com/us1/billing/manage-billing/billing-overview",
    },
    "telegram": {"order": 20, "name": "Telegram bot token", "revoke": "in Telegram open @BotFather, choose the bot and get a new token for it, so the old one stops working"},
    "slack": {"order": 21, "name": "Slack token or webhook", "revoke": "https://api.slack.com/apps → your app → regenerate the token or remove the webhook"},
    "discord": {"order": 22, "name": "Discord webhook", "revoke": "Discord server → Server Settings → Integrations → Webhooks → delete it"},
    "github": {"order": 23, "name": "GitHub token", "revoke": "https://github.com/settings/tokens (fine-grained: https://github.com/settings/personal-access-tokens)"},
    "gitlab": {"order": 24, "name": "GitLab token", "revoke": "https://gitlab.com/-/user_settings/personal_access_tokens (or the project/group Access tokens page)"},
    "npm": {"order": 25, "name": "npm token", "revoke": "https://www.npmjs.com/settings/~/tokens"},
    "pypi": {"order": 26, "name": "PyPI token", "revoke": "https://pypi.org/manage/account/token/"},
    "private-key": {"order": 27, "name": "Private key (SSH, TLS or signing)", "revoke": "replace the key pair wherever it is used and remove the old public key (for SSH: from authorized_keys and from GitHub/GitLab settings)"},
    "database": {"order": 28, "name": "Database password", "revoke": "change the password at the database host, then update your apps"},
    "unknown-sk": {"order": 40, "name": "sk-... key, service not clear", "revoke": "look at the file: the variable name or base URL nearby tells you which service issued it (DeepSeek, Alibaba Model Studio, Moonshot, Xiaomi MiMo and others all use sk-...)"},
    "unknown": {"order": 41, "name": "Secret, service not clear", "revoke": "check the file to see which service it belongs to"},
    "env": {"order": 42, "name": "Secret in a .env file", "revoke": "check the variable name to see which service it belongs to"},
}


def service_info(key: str) -> dict:
    if key in SERVICES:
        return SERVICES[key]
    if key.startswith("database:"):
        d = dict(SERVICES["database"])
        d["name"] = f"Database password ({key.split(':', 1)[1]})"
        return d
    return SERVICES["unknown"]
