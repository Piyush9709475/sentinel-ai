"""Validated additive policy controls; built-in hard rules are not configurable."""

from __future__ import annotations

from collections.abc import Mapping


POLICY_DEFAULTS = {
    "extra_block_resource_patterns": [],
    "extra_review_resource_patterns": [],
    "extra_block_recipient_patterns": [],
}


def validate_policy_settings(settings: Mapping) -> dict[str, list[str]]:
    unknown = set(settings) - set(POLICY_DEFAULTS)
    if unknown:
        raise ValueError(f"Unknown policy setting(s): {', '.join(sorted(unknown))}.")
    validated = {}
    for key in POLICY_DEFAULTS:
        values = settings.get(key, [])
        if not isinstance(values, (list, tuple)) or len(values) > 50:
            raise ValueError(f"{key} must be a list of at most 50 patterns.")
        patterns = []
        for value in values:
            if not isinstance(value, str):
                raise ValueError(f"{key} entries must be strings.")
            pattern = value.strip()
            if not pattern or len(pattern) > 160 or any(ord(char) < 32 for char in pattern):
                raise ValueError(f"{key} contains an empty or invalid pattern.")
            patterns.append(pattern)
        validated[key] = sorted(set(patterns), key=str.casefold)
    return validated
