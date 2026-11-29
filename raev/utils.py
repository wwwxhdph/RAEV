"""Serialization used by the host, never as guard authority."""
import hashlib, json
from enum import Enum

def jsonable(value):
    if hasattr(value, "model_dump"):
        return jsonable(value.model_dump(mode="json"))
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [jsonable(v) for v in value]
    if isinstance(value, Enum):
        return value.value
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)

def digest(value):
    return hashlib.sha256(json.dumps(jsonable(value), sort_keys=True,
                                     ensure_ascii=False).encode()).hexdigest()
