"""Bounded provider receipt hygiene; no provider credentials are persisted."""
import base64
import hashlib
import json
import re


def redacted_response(raw, key, *, truncated=False):
    """Retain bounded text, redacting known literal/JSON/encoded key echoes.

    This does not claim to identify arbitrary secrets or adversarial encodings.
    Full response text stays in restrictive local custody, never public reports.
    """
    text = raw.decode("utf-8", errors="replace")
    encoded = {base64.b64encode(key.encode()).decode(), base64.urlsafe_b64encode(key.encode()).decode()}
    forms = {key, *encoded, *(v.rstrip('=') for v in encoded)}
    for _ in range(3):
        forms.update(json.dumps(v)[1:-1] for v in tuple(forms))
    found = False
    for value in sorted(forms, key=len, reverse=True):
        if value in text:
            found = True
            text = text.replace(value, "[REDACTED_PROVIDER_CREDENTIAL]")
    text, hex_count = re.subn(re.escape(key.encode().hex()), "[REDACTED_PROVIDER_CREDENTIAL]", text, flags=re.IGNORECASE)
    found = found or bool(hex_count)
    # Mixed literal and Unicode-escaped characters, including JSON nested in JSON.
    alternatives = []
    for char in key:
        escaped = r"\\+u" + f"{ord(char):04x}"
        values = [re.escape(char), escaped]
        if char == "/": values.append(r"\\+/")
        alternatives.append("(?:" + "|".join(values) + ")")
    text, count = re.subn("".join(alternatives), "[REDACTED_PROVIDER_CREDENTIAL]", text, flags=re.IGNORECASE)
    # Whole-key replacement above keeps historical full-echo receipt semantics.
    # Withhold otherwise unmatched long fragments, including encoded ends.
    # Eight literal characters is already a substantial accidental disclosure
    # of a high-entropy provider key. Do not scale that threshold with key length.
    width = 8
    fragments = {key[i:i + width] for i in range(len(key) - width + 1)}
    partial_forms = {key.encode().hex(), *encoded,
                     ''.join('\\u%04x' % ord(c) for c in key)}
    for _ in range(3):
        partial_forms.update(json.dumps(v)[1:-1] for v in tuple(partial_forms))
    for value in partial_forms:
        # Corresponding encoded prefix/suffix length, including nested escaping.
        size = max(8, (len(value) * width + len(key) - 1) // len(key))
        fragments.update((value[:size], value[-size:]))
    partial = any(fragment.lower() in text.lower() for fragment in fragments)
    if partial: text = "[WITHHELD_PARTIAL_PROVIDER_CREDENTIAL]"
    # A cut at the response limit could leave an unmatched credential prefix.
    # Keep its count/hash and explicit loss marker, never that partial body.
    if truncated: text = "[WITHHELD_TRUNCATED_PROVIDER_RESPONSE]"
    return {"body_utf8_redacted": text, "credential_echo_redacted": found or bool(count) or partial,
            "partial_credential_echo_withheld": partial,
            "body_withheld_due_to_truncation": truncated,
            "raw_body_sha256": hashlib.sha256(raw).hexdigest(), "received_body_bytes": len(raw),
            "utf8_lossless": text.encode() == raw if not found and not count and not partial and not truncated else None}


def usage_record(response):
    """Provider-reported token usage, not verified billing; absent stays unknown."""
    value = response.get("usage") if isinstance(response, dict) else None
    if not isinstance(value, dict): return {"status": "UNKNOWN"}
    result = {}
    for name in ("prompt_tokens", "completion_tokens", "total_tokens"):
        token_count = value.get(name)
        if type(token_count) is not int or not 0 <= token_count <= 10**9:
            return {"status": "INVALID"}
        result[name] = token_count
    if result["total_tokens"] != result["prompt_tokens"] + result["completion_tokens"]:
        return {"status": "INVALID"}
    details = value.get("prompt_tokens_details")
    cached = details.get("cached_tokens", 0) if isinstance(details, dict) else 0
    if type(cached) is not int or not 0 <= cached <= result["prompt_tokens"]:
        return {"status": "INVALID"}
    return dict(result, cached_tokens=cached, status="PROVIDER_REPORTED", billing_verified=False)
