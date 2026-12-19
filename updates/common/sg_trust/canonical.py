"""JSON that has exactly one spelling, so that every language signs and checks the same bytes."""

import json

from . import TrustError

MAX_INTEGER = 2 ** 53 - 1
MAX_DEPTH = 32
MAX_DOCUMENT = 4 * 1024 * 1024


def _refuse_number(text: str):
    raise TrustError("manifest_invalid", f"Number {text[:40]} is not allowed, only integers are.")


def _integer(text: str) -> int:
    # Long digit strings are refused before int() spends time on them.
    if len(text) > 17 or abs(int(text)) > MAX_INTEGER or text == "-0":
        raise TrustError("manifest_invalid", "An integer is out of range.")
    return int(text)


def _object(pairs: list) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise TrustError("manifest_invalid", "A key occurs twice in one object.")
    return result


def loads(data: bytes, limit: int = MAX_DOCUMENT):
    """Reads untrusted JSON: no duplicate keys, floats, control characters or excessive nesting."""
    if len(data) > limit:
        raise TrustError("manifest_invalid", "The document is too large.")
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_object, parse_int=_integer,
                           parse_float=_refuse_number, parse_constant=_refuse_number)
    except (ValueError, RecursionError) as error:
        raise TrustError("manifest_invalid", f"The document is not valid JSON: {type(error).__name__}.") from None
    _check(value, 0)
    return value


def _check(value, depth: int) -> None:
    if depth > MAX_DEPTH:
        raise TrustError("manifest_invalid", "The document is nested too deeply.")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TrustError("manifest_invalid", "A key is not a string.")
            _check(key, depth + 1)
            _check(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check(item, depth + 1)
    elif isinstance(value, str):
        if any(ord(char) < 32 or 127 <= ord(char) < 160 or 0xD800 <= ord(char) < 0xE000 for char in value):
            raise TrustError("manifest_invalid", "A string contains control characters.")
    elif isinstance(value, bool) or value is None:
        pass
    elif not isinstance(value, int) or abs(value) > MAX_INTEGER:
        raise TrustError("manifest_invalid", f"A value of type {type(value).__name__} is not allowed.")


def dumps(value) -> bytes:
    """Canonical JSON as in TUF: sorted keys, no spaces, only the quote and the backslash are escaped."""
    _check(value, 0)
    return _write(value).encode("utf-8")


def _write(value) -> str:
    if isinstance(value, dict):
        return "{" + ",".join(f"{_write(key)}:{_write(value[key])}" for key in sorted(value)) + "}"
    if isinstance(value, list):
        return "[" + ",".join(map(_write, value)) + "]"
    if isinstance(value, str):
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return {None: "null", True: "true", False: "false"}[value] if value is None or isinstance(value, bool) else str(value)
