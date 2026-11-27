"""Validate the Draft 2020-12 keywords used by the bundled contracts."""

import binascii
from functools import cache
import json
import math
import re
from pathlib import Path


class SchemaError(ValueError):
    """A document does not satisfy its schema."""


SCHEMAS = Path(__file__).resolve().parents[1] / "schema"
_TYPES = {
    "null": lambda value: value is None,
    "object": lambda value: type(value) is dict,
    "array": lambda value: type(value) is list,
    "string": lambda value: type(value) is str,
    "boolean": lambda value: type(value) is bool,
    "integer": lambda value: type(value) is int or (
        type(value) is float and value.is_integer()
    ),
    "number": lambda value: type(value) is int or (
        type(value) is float and math.isfinite(value)
    ),
}


@cache
def _load(name):
    return json.loads((SCHEMAS / name).read_text(encoding="utf-8"))


def equal(left, right):
    """Compare JSON values without Python's bool/int coercion."""
    if type(left) is not type(right):
        return False
    if isinstance(left, list):
        return len(left) == len(right) and all(equal(a, b) for a, b in zip(left, right))
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(equal(left[key], right[key]) for key in left)
    return left == right


def validate(value, name):
    schema = _load(f"{name}.schema.json")
    _check(value, schema, schema, "$")


def _matches(value, schema, root, path):
    try:
        _check(value, schema, root, path)
    except SchemaError:
        return False
    return True


def _one_of(value, choices, root, path):
    # Tagged unions in the contracts use unique discriminators. Select their
    # branch directly so nested values stay linear and errors retain a path.
    if isinstance(value, dict):
        for tag in ("kind", "op"):
            variants = [choice.get("properties", {}).get(tag, {}).get("const") for choice in choices]
            if all(isinstance(key, str) for key in variants) and len(set(variants)) == len(variants):
                key = value.get(tag)
                if key not in variants:
                    raise SchemaError(f"{path}.{tag}: unknown or missing tag")
                _check(value, choices[variants.index(key)], root, path)
                return
    if sum(_matches(value, choice, root, path) for choice in choices) != 1:
        raise SchemaError(f"{path}: expected exactly one matching schema")


def _check(value, schema, root, path):
    if schema is True:
        return
    if schema is False:
        raise SchemaError(f"{path}: unexpected property or value")
    if "$ref" in schema:
        name, _, pointer = schema["$ref"].partition("#")
        ref_root = _load(name) if name else root
        ref = ref_root
        for item in pointer.split("/")[1:]:
            ref = ref[item.replace("~1", "/").replace("~0", "~")]
        _check(value, ref, ref_root, path)
    if "type" in schema and not _TYPES[schema["type"]](value):
        raise SchemaError(f"{path}: expected {schema['type']}")
    if "const" in schema and not equal(value, schema["const"]):
        raise SchemaError(f"{path}: expected {schema['const']!r}")
    if "enum" in schema and not any(equal(value, item) for item in schema["enum"]):
        raise SchemaError(f"{path}: expected one of {schema['enum']}")
    if "oneOf" in schema:
        _one_of(value, schema["oneOf"], root, path)
    for clause in schema.get("allOf", ()):
        _check(value, clause, root, path)
    if "if" in schema:
        branch = "then" if _matches(value, schema["if"], root, path) else "else"
        _check(value, schema.get(branch, True), root, path)
    if isinstance(value, dict):
        if len(value) < schema.get("minProperties", 0):
            raise SchemaError(f"{path}: expected at least {schema['minProperties']} properties")
        for key in schema.get("required", ()):
            if key not in value:
                raise SchemaError(f"{path}.{key}: required property missing")
        properties = schema.get("properties", {})
        for key, item in value.items():
            _check(item, properties.get(key, schema.get("additionalProperties", True)),
                   root, f"{path}.{key}")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            raise SchemaError(f"{path}: expected at least {schema['minItems']} items")
        if len(value) > schema.get("maxItems", math.inf):
            raise SchemaError(f"{path}: expected at most {schema['maxItems']} items")
        if schema.get("uniqueItems") and any(
            equal(item, prior) for index, item in enumerate(value) for prior in value[:index]
        ):
            raise SchemaError(f"{path}: duplicate array item")
        for index, item in enumerate(value):
            _check(item, schema.get("items", True), root, f"{path}[{index}]")
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            raise SchemaError(f"{path}: expected at least {schema['minLength']} characters")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            raise SchemaError(f"{path}: expected at most {schema['maxLength']} characters")
        if "pattern" in schema and re.fullmatch(schema["pattern"], value) is None:
            raise SchemaError(f"{path}: string does not match the required pattern")
        if schema.get("contentEncoding") == "base64":
            try:
                binascii.a2b_base64(value, strict_mode=True)
            except (binascii.Error, ValueError) as exc:
                raise SchemaError(f"{path}: invalid base64 data") from exc
    if type(value) in (int, float):
        for key, passed in (
            ("minimum", value >= schema.get("minimum", -math.inf)),
            ("maximum", value <= schema.get("maximum", math.inf)),
        ):
            if not passed:
                raise SchemaError(f"{path}: violates {key} {schema[key]}")


def require_json(value, path="$", depth=0):
    """Reject YAML data outside the JSON model, including cyclic aliases."""
    if depth > 128:
        raise SchemaError(f"{path}: JSON nesting limit exceeded")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise SchemaError(f"{path}: object keys must be strings")
            require_json(item, f"{path}.{key}", depth + 1)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            require_json(item, f"{path}[{index}]", depth + 1)
    elif value is not None and type(value) not in (str, bool, int, float):
        raise SchemaError(f"{path}: expected a JSON value")
    elif type(value) is float and not math.isfinite(value):
        raise SchemaError(f"{path}: non-finite number")
