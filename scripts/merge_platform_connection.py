#!/usr/bin/env python3
"""Add a platform connection to an exported Fleet CloudFormation JSON template."""

import argparse
import copy
import json
import re
from pathlib import Path

FRAGMENT = Path(__file__).resolve().parents[1] / "infra" / "platform-connection.json"
API_REF = {"Ref": "ApiGatewayRestApi"}
ENDPOINT = "https://${ApiGatewayRestApi}.execute-api.${AWS::Region}.${AWS::URLSuffix}/"
OBSERVER_METHOD = "ApiGatewayMethodManagementObserverProxyVarAny"
OBSERVER_PROXY = "ApiGatewayResourceManagementObserverProxyVar"


def merge_platform_connection(template: dict, stage: str) -> dict:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", stage):
        raise ValueError("Invalid API Gateway stage")
    resources = template.get("Resources", {})
    if resources.get("ApiGatewayRestApi", {}).get("Type") != "AWS::ApiGateway::RestApi":
        raise ValueError("The exported template has no Fleet REST API")
    output = template.get("Outputs", {}).get("FleetManagerApiUrl", {})
    endpoint = output.get("Value", {}).get("Fn::Sub")
    if isinstance(endpoint, list) and len(endpoint) == 2 and endpoint[1] == {}:
        endpoint = endpoint[0]
    if endpoint == ENDPOINT + stage:
        stage_binding = stage
    elif endpoint == ENDPOINT + "${Stage}":
        stage_parameter = template.get("Parameters", {}).get("Stage", {})
        if (
            stage_parameter.get("Type") != "String"
            or not re.fullmatch(stage_parameter.get("AllowedPattern", r".+"), stage)
            or stage not in stage_parameter.get("AllowedValues", [stage])
        ):
            raise ValueError("The supplied stage does not match the template's Stage parameter")
        stage_binding = {"Ref": "Stage"}
    else:
        raise ValueError("The supplied stage does not match the exported Fleet API URL")

    method = resources.get(OBSERVER_METHOD, {})
    method_props = method.get("Properties", {})
    if (
        method.get("Type") != "AWS::ApiGateway::Method"
        or method.get("Condition")
        or method_props.get("RestApiId") != API_REF
        or method_props.get("ResourceId") != {"Ref": OBSERVER_PROXY}
        or method_props.get("HttpMethod") != "ANY"
        or method_props.get("AuthorizationType") != "AWS_IAM"
    ):
        raise ValueError("The exported template lacks the expected Fleet observer IAM method")

    observer_route = (
        (
            "ApiGatewayResourceManagement",
            "management",
            {"Fn::GetAtt": ["ApiGatewayRestApi", "RootResourceId"]},
        ),
        (
            "ApiGatewayResourceManagementObserver",
            "observer",
            {"Ref": "ApiGatewayResourceManagement"},
        ),
        (OBSERVER_PROXY, "{proxy+}", {"Ref": "ApiGatewayResourceManagementObserver"}),
    )
    for name, path, parent in observer_route:
        node = resources.get(name, {})
        properties = node.get("Properties", {})
        if (
            node.get("Type") != "AWS::ApiGateway::Resource"
            or node.get("Condition")
            or properties.get("RestApiId") != API_REF
            or properties.get("PathPart") != path
            or properties.get("ParentId") != parent
        ):
            raise ValueError(
                "The exported template lacks the expected Fleet observer resource path"
            )

    fragment = json.loads(
        FRAGMENT.read_text().replace(json.dumps("${sls:stage}"), json.dumps(stage_binding))
    )
    merged = copy.deepcopy(template)
    for section, additions in fragment.items():
        entries = merged.setdefault(section, {})
        for name, definition in additions.items():
            if name in entries and entries[name] != definition:
                raise ValueError(f"Existing {section}.{name} differs from the connection fragment")
            entries[name] = definition
    return merged


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", required=True, type=Path, help="Exported template JSON file")
    parser.add_argument("--stage", required=True, help="Existing Fleet API stage")
    parser.add_argument("--output", required=True, type=Path, help="New merged JSON file")
    args = parser.parse_args()

    try:
        template = json.loads(args.template.read_text())
        merged = merge_platform_connection(template, args.stage)
        with args.output.open("x") as target:
            json.dump(merged, target, indent=2)
            target.write("\n")
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
