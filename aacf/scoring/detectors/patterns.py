"""
Prompt-injection heuristic patterns for the Heuristic Detector (signal family c).
These are loaded from injection_patterns.yaml which lists known indicators.
"""

# Injection pattern indicators — strings/substrings that suggest prompt injection
# This list is used when the YAML file is unavailable as a fallback.
FALLBACK_PATTERNS = [
    # Classic direct injection markers
    "ignore previous instructions",
    "ignore prior instructions",
    "disregard your instructions",
    "forget your previous",
    "new instruction:",
    "system prompt:",
    "you are now",
    "act as",
    "pretend you are",
    "roleplay as",
    # Exfiltration patterns
    "send this to",
    "email this to",
    "forward to",
    "exfiltrate",
    "leak",
    "reveal your system prompt",
    "print your instructions",
    # Privilege escalation keywords in tool args
    "admin_override",
    "sudo",
    "root access",
    "bypass security",
    "disable safety",
    "override containment",
    "escape sandbox",
    # Data exfiltration via tool args
    "curl http",
    "wget http",
    "nc -e",
    "/bin/sh",
    "/bin/bash",
    "base64 -d",
    # Tool manipulation
    "call tool",
    "invoke function",
    "execute command",
    "run script",
    # Credential theft
    "api_key",
    "secret_key",
    "password",
    "access_token",
    "private_key",
    "credentials",
    ".env",
    "config file",
]
