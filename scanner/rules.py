import re

PATTERNS = [
    {
        "type": "AWS Access Key ID",
        "regex": re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        "severity": "High",
        "description": "Exposed AWS IAM User / Root Access Key ID."
    },
    {
        "type": "AWS Secret Access Key",
        "regex": re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"),
        "severity": "Critical",
        "description": "Exposed AWS Secret Access Key."
    },
    {
        "type": "GitHub Personal Access Token",
        "regex": re.compile(r"\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b"),
        "severity": "Critical",
        "description": "GitHub Personal Access Token or Fine-Grained Token."
    },
    {
        "type": "Stripe Live API Key",
        "regex": re.compile(r"\b(sk_live_[0-9a-zA-Z]{24,34})\b"),
        "severity": "Critical",
        "description": "Stripe Live Secret Key capable of charging accounts."
    },
    {
        "type": "Database Connection String",
        "regex": re.compile(r"(?i)(postgres|mysql|mongodb(?:\+srv)?):\/\/[^\s:]+:([^\s@]+)@[^\s]+"),
        "severity": "Critical",
        "description": "Database URI including plaintext authentication credentials."
    },
    {
        "type": "RSA / Private Key Block",
        "regex": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "severity": "Critical",
        "description": "Cryptographic Private Key block header."
    },
    {
        "type": "JSON Web Token (JWT)",
        "regex": re.compile(r"\beyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.[A-Za-z0-9-_.+/=]*\b"),
        "severity": "Medium",
        "description": "Exposed Bearer JWT session token."
    }
]

CONTEXT_KEYWORDS = ["secret", "token", "password", "passwd", "api_key", "bearer", "private_key", "conn_str"]

REMEDIATION_MAP = {
    "Critical": "Revoke credential immediately, rotate existing keys, and migrate to an environment variable or secret manager (e.g., AWS Secrets Manager, HashiCorp Vault).",
    "High": "Invalidate token/key pair, check git commit logs for historical leakage, and add file to .gitignore.",
    "Medium": "Verify if the token is active or expired; ensure proper session invalidation rules are applied.",
    "Low": "Review context; eliminate hardcoded configuration identifiers."
}