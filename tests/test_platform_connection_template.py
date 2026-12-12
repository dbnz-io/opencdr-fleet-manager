import copy
import json

import pytest

from scripts.merge_platform_connection import (
    API_REF,
    ENDPOINT,
    OBSERVER_METHOD,
    OBSERVER_PROXY,
    merge_platform_connection,
)


@pytest.fixture
def template():
    resources = {"ApiGatewayRestApi": {"Type": "AWS::ApiGateway::RestApi"}}
    paths = (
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
    for name, path, parent in paths:
        resources[name] = {
            "Type": "AWS::ApiGateway::Resource",
            "Properties": {
                "RestApiId": API_REF,
                "PathPart": path,
                "ParentId": parent,
            },
        }
    resources[OBSERVER_METHOD] = {
        "Type": "AWS::ApiGateway::Method",
        "Properties": {
            "RestApiId": API_REF,
            "ResourceId": {"Ref": OBSERVER_PROXY},
            "HttpMethod": "ANY",
            "AuthorizationType": "AWS_IAM",
        },
    }
    return {
        "Parameters": {"ExistingParameter": {"Type": "String"}},
        "Outputs": {"FleetManagerApiUrl": {"Value": {"Fn::Sub": ENDPOINT + "prod"}}},
        "Resources": resources,
    }


def test_merges_without_changing_existing_values(template):
    original = copy.deepcopy(template)
    merged = merge_platform_connection(template, "prod")
    assert template == original
    for section, entries in original.items():
        assert {name: merged[section][name] for name in entries} == entries
    assert set(merged["Resources"]) - set(original["Resources"]) == {
        "PlatformConnectionInvokeRole",
        "PlatformConnectionSecret",
    }
    assert merge_platform_connection(merged, "prod") == merged


def test_connection_grants_only_platform_iam_reads_and_outputs_only_arn(template):
    merged = merge_platform_connection(template, "prod")
    role = merged["Resources"]["PlatformConnectionInvokeRole"]
    trust = role["Properties"]["AssumeRolePolicyDocument"]["Statement"]
    assert trust == [
        {
            "Effect": "Allow",
            "Principal": {"AWS": {"Ref": "PlatformBootstrapRoleArn"}},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"sts:ExternalId": {"Ref": "PlatformExternalId"}}},
        }
    ]
    policy = role["Properties"]["Policies"][0]["PolicyDocument"]["Statement"]
    assert len(policy) == 1
    assert policy[0]["Action"] == "execute-api:Invoke"
    *base, stackset = policy[0]["Resource"]
    resources = [entry["Fn::Sub"] for entry in base]
    assert [resource[0].split("/", 2)[2] for resource in resources] == [
        "GET/management/observer/v1/status",
        "GET/management/observer/v1/agents",
        "GET/management/observer/v1/detections",
        "GET/management/observer/v1/detections/detail",
    ]
    assert all(
        "*" not in resource[0] and resource[1] == {"Stage": "prod"} for resource in resources
    )
    condition, route, fallback = stackset["Fn::If"]
    assert condition == "StackSetEvidenceEnabled"
    assert route["Fn::Sub"][0].split("/", 2)[2] == "GET/management/observer/v1/deployments/stackset"
    assert "*" not in route["Fn::Sub"][0] and route["Fn::Sub"][1] == {"Stage": "prod"}
    assert fallback == {"Ref": "AWS::NoValue"}
    assert merged["Parameters"]["StackSetEvidenceObject"]["Default"] == ""

    secret = merged["Resources"]["PlatformConnectionSecret"]
    assert secret["Type"] == "AWS::SecretsManager::Secret"
    value, mapping = secret["Properties"]["SecretString"]["Fn::Sub"]
    record = json.loads(value)
    assert set(record) == {
        "version",
        "endpoint",
        "accountId",
        "region",
        "stage",
        "roleArn",
        "externalId",
    }
    assert record["version"] == 1
    assert mapping == {"Stage": "prod"}
    assert merged["Parameters"]["PlatformExternalId"]["NoEcho"] is True
    output = merged["Outputs"]["PlatformConnectionSecretArn"]
    assert output["Value"] == {"Ref": "PlatformConnectionSecret"}
    assert role["Condition"] == secret["Condition"] == output["Condition"]


def test_refuses_wrong_api_stage_changed_read_and_resource_collision(template):
    with pytest.raises(ValueError, match="stage does not match"):
        merge_platform_connection(template, "staging")
    method = template["Resources"][OBSERVER_METHOD]["Properties"]
    method["AuthorizationType"] = "NONE"
    with pytest.raises(ValueError, match="Fleet observer IAM method"):
        merge_platform_connection(template, "prod")
    method["AuthorizationType"] = "AWS_IAM"
    proxy = template["Resources"][OBSERVER_PROXY]["Properties"]
    proxy["PathPart"] = "api"
    with pytest.raises(ValueError, match="Fleet observer resource path"):
        merge_platform_connection(template, "prod")
    proxy["PathPart"] = "{proxy+}"
    template["Resources"]["PlatformConnectionSecret"] = {"Type": "AWS::SSM::Parameter"}
    with pytest.raises(ValueError, match="differs"):
        merge_platform_connection(template, "prod")


def test_parameterized_stage_keeps_ref_and_leaves_legacy_mode_off(template):
    template["Parameters"]["Stage"] = {"Type": "String", "AllowedPattern": "[a-z][a-z0-9-]{0,17}"}
    template["Parameters"]["LegacyApiEnabled"] = {"Type": "String", "Default": "false"}
    template["Outputs"]["FleetManagerApiUrl"]["Value"] = {"Fn::Sub": ENDPOINT + "${Stage}"}
    merged = merge_platform_connection(template, "prod")
    assert merged["Parameters"]["LegacyApiEnabled"] == template["Parameters"]["LegacyApiEnabled"]
    role, secret = (
        merged["Resources"][name]
        for name in ("PlatformConnectionInvokeRole", "PlatformConnectionSecret")
    )
    resources = role["Properties"]["Policies"][0]["PolicyDocument"]["Statement"][0]["Resource"]
    *base, stackset = resources
    assert all(value["Fn::Sub"][1] == {"Stage": {"Ref": "Stage"}} for value in base)
    assert stackset["Fn::If"][1]["Fn::Sub"][1] == {"Stage": {"Ref": "Stage"}}
    assert secret["Properties"]["SecretString"]["Fn::Sub"][1] == {"Stage": {"Ref": "Stage"}}
    with pytest.raises(ValueError, match="Stage parameter"):
        merge_platform_connection(template, "PROD")
