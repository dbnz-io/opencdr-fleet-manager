"""Single-attempt transports. Never include provider URLs, bodies or credentials in errors."""

import base64
import http.client
import ipaddress
import re
import socket
import ssl
from urllib.parse import urlsplit

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from .models import FleetError, json_text

CHANNELS = ("slack", "discord", "email", "securityhub", "jira", "webhook")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")
AWS_CONFIG = Config(connect_timeout=2, read_timeout=3, retries={"total_max_attempts": 1})


def _require(ok):
    if not ok:
        raise FleetError("invalid_notification_destination")


def _endpoint(url):
    try:
        parsed = urlsplit(url)
        host = parsed.hostname or ""
        _require(
            parsed.scheme == "https"
            and parsed.netloc.lower() in (host, host + ":443")
            and not parsed.fragment
            and url.isascii()
            and not re.search(r"[\x00-\x20\x7f\\#]", url)
            and len(host) <= 253
            and re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", host)
            and not host.endswith((".localhost", ".local", ".internal", ".home.arpa"))
        )
        return parsed
    except (ValueError, UnicodeError):
        raise FleetError("invalid_notification_destination") from None


def validate(channel, config, owner):
    _require(isinstance(config, dict) and len(json_text(config).encode()) <= 3900)
    _require(
        all(
            isinstance(v, str) and v and v.strip() == v and v.isprintable() for v in config.values()
        )
    )
    if channel == "securityhub":
        _require(not config)
    elif channel == "email":
        _require(set(config) == {"topic_arn"})
        region = owner["home_region"]
        partition = (
            "aws-cn"
            if region.startswith("cn-")
            else "aws-us-gov"
            if region.startswith("us-gov-")
            else "aws"
        )
        prefix = f"arn:{partition}:sns:{region}:{owner['account_id']}:"
        _require(
            re.fullmatch(re.escape(prefix) + r"opencdr-[A-Za-z0-9_-]{1,248}", config["topic_arn"])
        )
    elif channel == "jira":
        _require(set(config) == {"base_url", "project_key", "email", "api_token"})
        url = _endpoint(config["base_url"])
        _require(
            re.fullmatch(r"[a-z0-9-]+\.atlassian\.net", url.hostname)
            and url.path in ("", "/")
            and not url.query
            and re.fullmatch(r"[A-Z][A-Z0-9_]{1,39}", config["project_key"])
            and re.fullmatch(r"[^\s:@]+@[^\s:@]+", config["email"])
        )
    else:
        _require(channel in ("slack", "discord", "webhook") and set(config) == {"webhook_url"})
        url = _endpoint(config["webhook_url"])
        if channel == "slack":
            _require(
                url.hostname == "hooks.slack.com"
                and not url.query
                and re.fullmatch(
                    r"/services/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+/[A-Za-z0-9_-]+", url.path
                )
            )
        if channel == "discord":
            _require(
                url.hostname in ("discord.com", "discordapp.com")
                and not url.query
                and re.fullmatch(r"/api(?:/v[0-9]+)?/webhooks/[0-9]+/[A-Za-z0-9_.-]+", url.path)
            )


def _address(host):
    # Pin one public IPv4 address for the TLS socket. No redirects, proxies or second lookup.
    entries = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
    _require(entries)
    for entry in entries:
        ip = ipaddress.IPv4Address(entry[4][0])
        _require(ip.is_global and not ip.is_multicast and not ip.is_reserved)
    return entries[0][4]


def _post(url, headers, body, channel):
    parsed = _endpoint(url)
    host = parsed.hostname
    address = _address(host)
    conn = http.client.HTTPSConnection(host, timeout=3)
    conn.auto_open = False
    # Resolve once above and send SNI for the original authenticated hostname.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
        stream.settimeout(3)
        stream.connect(address)
        with ssl.create_default_context().wrap_socket(stream, server_hostname=host) as secured:
            conn.sock = secured
            try:
                path = parsed.path or "/"
                if parsed.query:
                    path += "?" + parsed.query
                conn.request(
                    "POST",
                    path,
                    body=json_text(body).encode(),
                    headers={"Content-Type": "application/json", **headers},
                )
                with conn.getresponse() as response:
                    if 400 <= response.status < 500 and response.status != 408:
                        return "failed"
                    if channel == "slack" and response.status == 200:
                        return "accepted" if response.read(32).strip() == b"ok" else "unknown"
                    if channel == "jira" and response.status == 201:
                        return "accepted"
                    if channel == "discord" and response.status in {200, 204}:
                        return "accepted"
                    if channel == "webhook" and 200 <= response.status < 300:
                        return "accepted"
                    return "unknown"
            finally:
                conn.close()


def _aws(channel, config, owner, message, title):
    region, account = owner["home_region"], owner["account_id"]
    if channel == "email":
        client = boto3.client("sns", region_name=region, config=AWS_CONFIG)
        result = client.publish(
            TopicArn=config["topic_arn"], Subject=title, Message=json_text(message)
        )
        return "accepted" if result.get("MessageId") else "unknown"
    client = boto3.client("securityhub", region_name=region, config=AWS_CONFIG)
    partition = client.meta.partition
    product = f"arn:{partition}:securityhub:{region}:{account}:product/{account}/default"
    stamp = message["timestamp"]
    finding = {
        "SchemaVersion": "2018-10-08",
        "Id": product + "/opencdr/" + message["request_id"],
        "ProductArn": product,
        "GeneratorId": "opencdr-fleet-manager",
        "Types": ["Software and Configuration Checks/Industry and Regulatory Standards"],
        "AwsAccountId": account,
        "CreatedAt": stamp,
        "UpdatedAt": stamp,
        "Title": title,
        "Description": json_text(message)[:1024],
        "Severity": {"Label": message["severity"]},
        "Resources": [{"Type": "AwsAccount", "Id": message.get("account_id", account)}],
    }
    result = client.batch_import_findings(Findings=[finding])
    if result.get("FailedCount") == 1:
        return "failed"
    return (
        "accepted"
        if result.get("SuccessCount") == 1 and result.get("FailedCount") == 0
        else "unknown"
    )


def send(channel, config, owner, message):
    """Call a provider once. Ambiguous results never trigger a retry here."""
    try:
        validate(channel, config, owner)
        title = (
            "OpenCDR Fleet notification test"
            if message["test"]
            else (f"OpenCDR {message['severity']} detection in {message['account_id']}")
        )
        if channel in ("email", "securityhub"):
            return _aws(channel, config, owner, message, title)
        detail = title + "\n" + "\n".join(f"{k}: {v}" for k, v in message.items())
        if channel == "jira":
            credential = base64.b64encode(
                (config["email"] + ":" + config["api_token"]).encode()
            ).decode()
            issue = {
                "fields": {
                    "project": {"key": config["project_key"]},
                    "summary": title,
                    "issuetype": {"name": "Task"},
                    "description": {
                        "type": "doc",
                        "version": 1,
                        "content": [
                            {"type": "paragraph", "content": [{"type": "text", "text": detail}]}
                        ],
                    },
                }
            }
            return _post(
                config["base_url"].rstrip("/") + "/rest/api/3/issue",
                {"Authorization": "Basic " + credential},
                issue,
                channel,
            )
        if channel == "discord":
            body = {"content": detail, "allowed_mentions": {"parse": []}}
        elif channel == "slack":
            body = {"text": detail, "mrkdwn": False, "unfurl_links": False, "unfurl_media": False}
        else:
            body = message
        return _post(config["webhook_url"], {}, body, channel)
    except FleetError:
        return "failed"
    except ClientError as exc:
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
        return "failed" if 400 <= status < 500 and status != 408 else "unknown"
    except Exception:
        return "unknown"
