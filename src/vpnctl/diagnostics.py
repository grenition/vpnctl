import re


UUID = re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
URL = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s\"'<>]+")
SECRET_KEY = re.compile(r"(?i)(secret|password|private|token|uuid|credential)")


def secret_values(value: object) -> set[str]:
    if isinstance(value, str):
        return {value} if value else set()
    if isinstance(value, dict):
        return set().union(*(secret_values(item) for item in value.values()))
    if isinstance(value, (list, tuple)):
        return set().union(*(secret_values(item) for item in value))
    return set()


def redact(value: object, secrets: set[str] | None = None) -> object:
    if isinstance(value, dict):
        return {
            str(redact(str(key), secrets)): "[redacted]" if SECRET_KEY.search(str(key)) else redact(item, secrets)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(item, secrets) for item in value]
    if isinstance(value, str):
        result = URL.sub("[redacted-url]", UUID.sub("[redacted-uuid]", value))
        for secret in sorted(secrets or (), key=len, reverse=True):
            result = result.replace(secret, "[redacted]")
        return result
    return value
