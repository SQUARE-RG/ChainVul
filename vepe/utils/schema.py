import json
import os

from jsonschema.validators import Draft7Validator

from vepe.base import project_dir

json_schema_cache = dict()


def load_json_schema(name: str) -> str:
    if name in json_schema_cache:
        return json_schema_cache[name]
    path = os.path.join(project_dir, 'schema', f'{name}.schema.json')
    with open(path) as f:
        ret = json.load(f)
    json_schema_cache[name] = ret
    return ret


def check_schema(schema_name: str, content: dict | list) -> list:  # errors
    schema = load_json_schema(schema_name)
    validator = Draft7Validator(schema)
    return sorted(validator.iter_errors(content), key=lambda ee: ee.path)


def validate_schema(schema_name: str, content: dict | list) -> None:
    errors = check_schema(schema_name, content)
    if errors:
        error_messages = []
        for error in errors:
            path = ".".join([str(p) for p in error.path])
            error_messages.append(f"Error at '{path}': {error.message}")
        raise ValueError("Schema validation errors:\n" + "\n".join(error_messages))
