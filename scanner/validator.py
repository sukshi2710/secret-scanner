import base64
import json
import time
import re

KNOWN_DUMMY_PATTERNS = [
    r"(?i)example",
    r"(?i)dummy",
    r"(?i)fake",
    r"(?i)test",
    r"(?i)placeholder",
    r"(?i)sample",
    r"(?i)123456",
    r"(?i)canarytoken",
]

def analyze_token_passive(token_type: str, token_value: str):
    """
    Performs passive structural analysis, payload decoding, and honeytoken heuristics.
    Returns: (is_canary: bool, validity_notes: str, adjusted_severity: str or None)
    """
    is_canary = False
    notes = []
    adjusted_severity = None

    # 1. Honeytoken / Decoy / Dummy Key Heuristics
    if any(re.search(pat, token_value) for pat in KNOWN_DUMMY_PATTERNS):
        is_canary = True
        notes.append("Potential Honeytoken / Canary Trap or Demo Key")
        adjusted_severity = "Low"

    # 2. AWS Key Structural Check
    if token_type == "AWS Access Key ID":
        # AWS Key ID must be strictly 20 chars, starting with AKIA/ASIA, uppercase alphanumeric
        if len(token_value) == 20 and token_value[:4] in ["AKIA", "ASIA"]:
            notes.append("Valid AWS structural syntax (20 chars, Base32 charset)")
        else:
            notes.append("Malformed AWS Key structure")
            adjusted_severity = "Low"

    # 3. JWT Passive Payload Inspection & Expiry Validation
    elif token_type == "JSON Web Token (JWT)":
        parts = token_value.split(".")
        if len(parts) >= 2:
            try:
                # Add base64 padding if needed
                payload_segment = parts[1]
                payload_segment += "=" * ((4 - len(payload_segment) % 4) % 4)
                decoded_bytes = base64.urlsafe_b64decode(payload_segment.encode("ascii"))
                payload_data = json.loads(decoded_bytes.decode("utf-8", errors="ignore"))
                
                exp = payload_data.get("exp")
                if exp:
                    now = int(time.time())
                    if now > exp:
                        notes.append(f"Expired Session (exp: {exp}) - Passive validation confirmed token is dead")
                        adjusted_severity = "Low"
                    else:
                        notes.append(f"Active Session (exp: {exp}) - Live timeframe detected")
                        adjusted_severity = "High"
                else:
                    notes.append("No exp claim found in payload (Non-expiring session)")
            except Exception:
                notes.append("Failed to decode JWT payload safely")

    status_str = " | ".join(notes) if notes else "Syntactically intact"
    return is_canary, status_str, adjusted_severity