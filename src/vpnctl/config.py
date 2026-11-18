import re

from vpnctl.errors import ConfigError


def identifier(value: object, location: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,62}", value):
        raise ConfigError(f"{location}: expected an identifier matching [a-z][a-z0-9_-]{{0,62}}")
    return value


def text(value: object, location: str) -> str:
    if not isinstance(value, str) or not value or any(ord(c) < 32 for c in value):
        raise ConfigError(f"{location}: expected nonempty text without control characters")
    return value


def table(value: object, location: str, allowed: set[str]) -> dict:
    if not isinstance(value, dict):
        raise ConfigError(f"{location}: expected a table")
    if value.keys() - allowed:
        raise ConfigError(f"{location}: unknown fields")
    return value


def strings(value: object, location: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ConfigError(f"{location}: expected an array")
    result = tuple(text(item, location) for item in value)
    if len(set(result)) != len(result):
        raise ConfigError(f"{location}: duplicate values")
    return result


def port(value: object, location: str) -> int:
    if type(value) is not int or not 1 <= value <= 65535:
        raise ConfigError(f"{location}: expected a port between 1 and 65535")
    return value


