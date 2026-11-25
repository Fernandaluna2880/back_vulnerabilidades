import json
import sys
from pathlib import Path

METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}
PARAM_KEYS = {"name", "in", "required", "description", "allowEmptyValue", "deprecated"}


def convert_parameter(parameter):
    common = {key: value for key, value in parameter.items() if key in PARAM_KEYS}
    schema = {key: value for key, value in parameter.items() if key not in PARAM_KEYS and key != "collectionFormat"}
    if "collectionFormat" in parameter:
        schema["style"] = "form" if parameter["collectionFormat"] == "csv" else "simple"
    common["schema"] = schema
    return common


def convert_operation(operation):
    result = {key: value for key, value in operation.items() if key not in {"consumes", "produces", "parameters", "responses", "schemes"}}
    parameters = []
    request_body = None
    for parameter in operation.get("parameters", []):
        if parameter.get("in") == "body":
            request_body = {
                "required": parameter.get("required", False),
                "content": {"application/json": {"schema": parameter.get("schema", {})}},
            }
            if "description" in parameter:
                request_body["description"] = parameter["description"]
            continue
        parameters.append(convert_parameter(parameter))
    if parameters:
        result["parameters"] = parameters
    if request_body:
        result["requestBody"] = request_body
    responses = {}
    for code, response in operation.get("responses", {}).items():
        converted = {key: value for key, value in response.items() if key != "schema"}
        if "schema" in response:
            converted["content"] = {"application/json": {"schema": response["schema"]}}
        responses[code] = converted
    result["responses"] = responses
    return result


def convert(spec):
    base_path = spec.get("basePath", "")
    host = spec.get("host", "localhost")
    schemes = spec.get("schemes") or ["https"]
    paths = {}
    for path, item in spec.get("paths", {}).items():
        operations = {}
        for method, operation in item.items():
            if method.lower() in METHODS:
                operations[method.lower()] = convert_operation(operation)
        if operations:
            paths[path] = operations
    result = {
        "openapi": "3.0.3",
        "info": spec.get("info", {}),
        "servers": [{"url": f"{scheme}://{host}{base_path}"} for scheme in schemes],
        "paths": paths,
        "components": {
            "schemas": spec.get("definitions", {}),
            "securitySchemes": spec.get("securityDefinitions", {}),
        },
    }
    if spec.get("security"):
        result["security"] = spec["security"]
    if spec.get("tags"):
        result["tags"] = spec["tags"]
    return result


def main():
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent
    source = target / "swagger.json"
    if not source.exists():
        raise SystemExit(f"No existe {source}")
    spec = json.loads(source.read_text(encoding="utf-8"))
    result = convert(spec)
    (target / "openapi3.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    try:
        import yaml
    except ImportError:
        yaml = None
    if yaml is not None:
        (target / "openapi3.yaml").write_text(
            yaml.safe_dump(result, sort_keys=False, allow_unicode=True),
            encoding="utf-8",
        )
    print(f"OpenAPI 3.0 generado en {target / 'openapi3.json'} ({len(result['paths'])} paths)")


if __name__ == "__main__":
    main()
