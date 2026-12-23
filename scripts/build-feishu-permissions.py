#!/usr/bin/env python3
"""Build the gateway's Feishu policies from the official CLI catalog and public docs."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import time
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit, urlunsplit
from urllib.request import urlopen

INDEX = "https://open.feishu.cn/llms.txt"
CLI_REVISION = "ed1250820a5838b150a94488a8ecde50a0bdf009"
CLI_RAW = f"https://raw.githubusercontent.com/larksuite/cli/{CLI_REVISION}/"
CLI_SOURCE = f"https://github.com/larksuite/cli/blob/{CLI_REVISION}/"
CLI_CATALOG = "internal/registry/catalog/"
# The CLI checks this machine-readable export against `event list --json`.
CLI_EVENT_LIST = "cmd/event/testdata/golden/list_json.golden"
OUTPUT = Path(__file__).resolve().parents[1] / "internal/gateway/feishu_permissions.json"
EVENT_OUTPUT = OUTPUT.with_name("feishu_events.json")
EVENT_ID = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*")
FIELD_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
FIELD_PERMISSIONS = re.compile(r"字段权限要求|开通以下权限才能获取|权限后才会返回|仅在接收事件的机器人具备")
QUERY_FIELD_CONDITION = re.compile(r"当值为\s*`([a-z][a-z0-9_]*)`(?:时)?[，,]\s*字段权限要求")
QUERY_ENUM = re.compile(r"<br>\s*-\s*`?([a-z][a-z0-9_]*)`?\s*[：:]")
QUERY_DEFAULT = re.compile(r"默认值\*\*\s*[：:]\s*`([a-z][a-z0-9_]*)`")
JSON_EXAMPLE = re.compile(r"^\x60{3}[ \t]*(?:json|jsonc|javascript|js)?[ \t]*\r?\n(.*?)^\x60{3}[ \t]*\r?$", re.M | re.S)
JSON_EXAMPLE_TRIVIA = re.compile(r'"(?:[^"\\]|\\.)*"|//[^\r\n]*|/\*.*?\*/|,(?=\s*[}\]])', re.S)
LINK = r"https://open\.feishu\.cn/[^\s<>]+?\.{ext}(?=[)#\s]|$)"
PATH = re.compile(r"/open-apis/(?:[a-zA-Z0-9_.~-]+|:\w+|{\w+})(?:/(?:[a-zA-Z0-9_.~-]+|:\w+|{\w+}))*/?")
SCOPE_CODE = r"[a-z][a-zA-Z0-9_.-]*(?::[a-zA-Z0-9_.-]+)+"
SCOPE = re.compile(r"`(" + SCOPE_CODE + r")`|[（(](" + SCOPE_CODE + r")[)）]")
ROW = re.compile(r"^\s*\|?\s*([^|]+?)\s*\|\s*(.*?)\s*\|?\s*$")
RESPONSE = re.compile(r"(?m)^## (?:响应|SDK|返回|错误码)")
AUTH = re.compile(r"(?:tenant|app|user)_access_token")
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}

# These optional top-level search filters have their own scope. Any matching
# permission independently documented on a response field is retained.
JSON_SEARCH_FILTER_SCOPES = {
    ("POST", "/open-apis/corehr/v1/offboardings/search"): {
        "reasons": "corehr:employment.offboarding_reason.search:read",
        "employee_reasons": "corehr:employment.offboarding_reason.search:read",
    },
    ("POST", "/open-apis/corehr/v2/employees/search"): {
        "phone_number": "corehr:person.phone.search:read",
        "phone_number_list": "corehr:person.phone.search:read",
        "national_id_number_list": "corehr:person.national_id.search:read",
    },
    ("POST", "/open-apis/corehr/v2/probation/search"): {
        "final_assessment_grade": "corehr:probation.grade.search:read",
    },
}

# The batch-send document requires a sending scope and at least one target
# scope. The target-specific check is performed by Feishu on the original body.
# https://open.feishu.cn/document/server-docs/im-v1/batch_message/send-messages-in-batches.md
BATCH_SEND_SCOPES = [
    [identity, target]
    for identity in ("im:message", "im:message:send_as_bot")
    for target in ("im:message:send_multi_depts", "im:message:send_multi_users")
]
# The COT documentation is access-restricted and is not in the CLI catalog.
COT_DOCS = "https://open.feishu.cn/document/uAjLw4CM/ukTMukTMukTM/reference/im-v1/message_cot/"
COT_PATH = "/open-apis/im/v1/message_cot"
COT_ROUTES = (
    ("POST", COT_PATH, "create", "receive_id_with_origin"),
    ("PUT", COT_PATH, "update", "body_message_id"),
    ("POST", COT_PATH + "/complete/{cot_id}", "complete", "query_message_id"),
)
# These app administration operations can change the identity or permissions
# of the shared upstream app, or read application credentials.
CREDENTIAL_PREFIXES = (
    "/open-apis/auth/",
    "/open-apis/authen/",
    "/open-apis/jssdk/",
)
APP_GRANT_PREFIX = "/open-apis/application/v6/applications/{app_id}/"
APP_GRANT_ROUTES = {
    ("POST", "/open-apis/application/v6/scopes/apply"),
    ("GET", "/open-apis/application/v6/applications"),
    ("GET", "/open-apis/application/v6/applications/underauditlist"),
    ("PATCH", APP_GRANT_PREFIX + "contacts_range"),
    ("PATCH", APP_GRANT_PREFIX + "visibility"),
    ("PUT", APP_GRANT_PREFIX + "owner"),
    ("PUT", APP_GRANT_PREFIX + "collaborators"),
    # These official endpoints change grants or the event delivery destination.
    ("PATCH", "/open-apis/application/v7/applications/{app_id}/config"),
    ("POST", "/open-apis/application/v7/applications/{app_id}/publish"),
}
# The CLI's alternative scopes can include grants for user identity on
# methods that also support tenant tokens.
USER_SCOPES = {"im:chat:create_by_user", "im:message:get_as_user"}
# The catalog annotates response fields with data permission IDs, while the
# proxy checks the corresponding scope codes on the real app and consumer.
CLI_FIELD_SCOPES = {
    "file.meta.sec_label": "drive:file.meta.sec_label.read_only",
    "mail_contact.mail_address": "mail:user_mailbox.mail_contact.mail_address:read",
    "mail_contact.phone": "mail:user_mailbox.mail_contact.phone:read",
    "message.address": "mail:user_mailbox.message.address:read",
    "message.body": "mail:user_mailbox.message.body:read",
    "message.subject": "mail:user_mailbox.message.subject:read",
    "vc:meeting.artifact.note": "vc:meeting.artifact.note:read",
    "vc:meeting.artifact.verbatim": "vc:meeting.artifact.verbatim:read",
}


# The subscription endpoints for these events explicitly require a user token.
CALENDAR_SUBSCRIPTIONS = {
    "calendar.calendar.changed_v4": "calendar/subscription.md",
    "calendar.calendar.acl.created_v4": "calendar-acl/subscription.md",
    "calendar.calendar.acl.deleted_v4": "calendar-acl/subscription.md",
    "calendar.calendar.event.changed_v4": "calendar-event/subscription.md",
}

# Explicit paths for ambiguous field names or invalid JSON examples. Each path
# is taken from the event's own field table and payload example.
EVENT_FIELD_PATHS = {
    "approval.instance.trip_group_update_v4": {
        "$.event.object.start_user.id.user_id": "user_id",
        "$.event.object.trip_peers[].id.user_id": "user_id",
    },
    "helpdesk.ticket_message.created_v1": {
        "$.event.sender_id.user_id": "user_id",
    },
}

# https://open.feishu.cn/document/server-docs/contact-v3/scope/events/updated.md
SCOPE_UPDATE_FIELD_LOCATIONS = {
    "department_id": ("departments[]",),
    "department_path": ("users[]",),
    "i18n_name": ("departments[]",),
    "leader_user_id": ("departments[]", "users[]"),
    "name": ("departments[]", "users[]"),
    "status": ("departments[]", "users[]"),
    "member_count": ("departments[]",),
}

# These subscription endpoints are declared in the respective pre-consume
# hooks, outside both CLI catalogs and the public Markdown index.
CLI_SUBSCRIPTIONS = {
    "board.whiteboard.updated_v1": ("画板内容变更", "whiteboard", (
        "/open-apis/board/v1/whiteboards/{whiteboard_id}/subscribe",
        "/open-apis/board/v1/whiteboards/{whiteboard_id}/unsubscribe",
    )),
    "task.task.update_user_access_v2": ("任务变更", "task", (
        "/open-apis/task/v2/task_v2/task_subscription",
    )),
}


def add_cli_subscriptions(routes, cli_events):
    for kind, (_, module, paths) in CLI_SUBSCRIPTIONS.items():
        groups = cli_events[kind].get("scopes")
        if not groups or not groups[0]:
            raise RuntimeError(f"Missing bot subscription scopes for {kind}")
        for path in paths:
            route = {"method": "POST", "path": path, "scopes": groups,
                     "source": f"{CLI_SOURCE}events/{module}/preconsume.go"}
            routes.setdefault(route_key(route), route)


def add_cli_message_batch_get(routes):
    # mget lives in the CLI shortcut source, outside the API catalog. The
    # gateway previously applied the single-message scope and field policy.
    single = routes[("GET", "/open-apis/im/v1/messages/{}")]
    route = {
        "method": "GET",
        "path": "/open-apis/im/v1/messages/mget",
        "source": f"{CLI_SOURCE}shortcuts/im/im_messages_mget.go",
    }
    for key in ("scopes", "fields", "request_fields"):
        if key in single:
            route[key] = single[key]
    routes.setdefault(route_key(route), route)


def make_reader(cache):
    def read(url):
        file = cache / hashlib.sha256(url.encode()).hexdigest() if cache else None
        if file and file.exists():
            return file.read_bytes().decode("utf-8")
        parts = urlsplit(url)
        target = urlunsplit(parts._replace(path=quote(parts.path, safe="/:%()+")))
        for attempt in range(3):
            try:
                with urlopen(target, timeout=15) as response:
                    content = response.read()
                if file:
                    file.write_bytes(content)
                return content.decode("utf-8")
            except HTTPError as err:
                if err.code in (403, 404):
                    return ""
            except OSError:
                pass
            time.sleep(attempt + 1)
        raise RuntimeError("Could not download " + url)

    return read


def links(content, ext):
    return set(re.findall(LINK.format(ext=ext), content))


def scope_codes(text):
    return sorted({a or b for a, b in SCOPE.findall(text)})


def table_rows(request):
    rows = {}
    for line in request.splitlines():
        match = ROW.match(line)
        if match:
            heading = match[1].split("<br>", 1)[0].strip().strip("`").lower()
            rows.setdefault(heading, []).append(match[2])
    return rows


def permissions_from_doc(rows, content):
    permission = " ".join(rows.get("权限要求", ()))
    if permission in ("无", "暂无", "无需权限"):
        return [[]]
    scope_text = re.split(r"\*\*注意事项\*\*|<br>\*\*说明\*\*", permission, maxsplit=1)[0]
    codes = scope_codes(scope_text)
    if not codes and re.fullmatch(SCOPE_CODE, scope_text):
        codes = [scope_text]
    alternatives = re.search(r"(?m)^\s*\|?\s*权限要求[^|]*任(?:一|意一)[^|]*\|", content)
    return [[code] for code in codes] if alternatives or len(codes) == 1 else []


def read_cli_events(read):
    entries = json.loads(read(CLI_RAW + CLI_EVENT_LIST))
    if not isinstance(entries, list) or not entries:
        raise RuntimeError("Empty or invalid Lark CLI event catalog")
    events = {}
    for entry in entries:
        kind = entry["event_type"]
        subscription_type = entry["subscription_type"]
        if not EVENT_ID.fullmatch(kind) or subscription_type not in ("event", "callback") or kind in events:
            raise RuntimeError(f"Invalid or duplicate Lark CLI event: {kind}")
        label = CLI_SUBSCRIPTIONS[kind][0] if kind in CLI_SUBSCRIPTIONS else entry["display_name"]
        rule = {"type": kind, "label": label, "source": CLI_SOURCE + CLI_EVENT_LIST}
        if kind == "app_ticket":
            rule["excluded"] = "credential_event"
        elif entry.get("auth_types") and "bot" not in entry["auth_types"]:
            rule["excluded"] = "user_subscription"
        else:
            scopes = sorted(set(entry.get("scopes", ())))
            if any(not re.fullmatch(SCOPE_CODE, scope) for scope in scopes):
                raise RuntimeError(f"Invalid Lark CLI scope for {kind}")
            rule["scopes"] = [scopes]
            if subscription_type == "callback":
                rule["callback"] = True
        events[kind] = rule
    return events


def event_example_field_paths(kind, content, field_groups):
    paths = {}

    def collect(value, path):
        if isinstance(value, dict):
            for key, child in value.items():
                if not FIELD_NAME.fullmatch(key):
                    continue
                name = key.lower()
                child_path = f"{path}.{name}"
                # A user_id object can contain open_id and union_id alongside
                # the protected user_id string.
                if name in field_groups and (name != "user_id" or not isinstance(child, (dict, list))):
                    paths[child_path] = name
                collect(child, child_path)
        elif isinstance(value, list):
            for child in value:
                collect(child, path + "[]")

    for block in JSON_EXAMPLE.finditer(content):
        # Feishu examples often include inline comments and trailing commas.
        sample = JSON_EXAMPLE_TRIVIA.sub(lambda token: token[0] if token[0].startswith('"') else "", block[1])
        try:
            envelope = json.loads(sample)
        except ValueError:
            continue
        if not isinstance(envelope, dict) or not isinstance(envelope.get("event"), dict):
            continue
        header = envelope.get("header")
        if isinstance(header, dict) and header.get("event_type") not in (None, kind):
            continue
        collect(envelope, "$")
    return dict(sorted(paths.items()))


def documented_event_field_paths(kind, content, rows, field_groups):
    paths = event_example_field_paths(kind, content, field_groups)
    paths.update(EVENT_FIELD_PATHS.get(kind, {}))
    documented = {}
    for path, name in paths.items():
        groups = field_groups[name]
        if kind == "contact.scope.updated_v3" and name in SCOPE_UPDATE_FIELD_LOCATIONS:
            # This page documents separate department and user fields that
            # share the same names, as well as unrelated user-group fields.
            parent = path.split(".")[-2]
            locations = SCOPE_UPDATE_FIELD_LOCATIONS[name]
            if parent not in locations:
                continue
            if len(locations) == 2:
                namespace = "contact:department." if parent == "departments[]" else "contact:user."
                groups = {group for group in groups if any(scope.startswith(namespace) for scope in group)}
        elif name == "name" and kind in (
            "contact.user.created_v3", "contact.user.deleted_v3", "contact.user.updated_v3"
        ):
            if path not in ("$.event.object.name", "$.event.old_object.name"):
                continue
        elif name != "user_id" and any(
            not FIELD_PERMISSIONS.search(row) for row in rows.get(name, ())
        ):
            # A matching name alone cannot determine which documented field
            # the permission applies to.
            continue
        if groups:
            documented[path] = sorted(groups)
    return dict(sorted(documented.items()))


def event_from_doc(url, content, cli_events):
    if url.endswith("/application-v6/event/app_ticket-events.md") and content.startswith("# app_ticket 事件"):
        # This credential event has a V1 example instead of an event metadata table.
        return {"type": "app_ticket", "label": "app_ticket 事件", "source": url, "excluded": "credential_event"}
    if not re.search(r"(?m)^\s*\|?\s*(?:事件类型|回调类型)\s*\|", content):
        return None
    rows = table_rows(content)
    event = rows.get("事件类型") or rows.get("回调类型") or []
    kind = event[0].strip("` ") if event else ""
    if not EVENT_ID.fullmatch(kind):
        return None
    title = next((line[2:].strip() for line in content.splitlines() if line.startswith("# ")), kind)
    rule = {"type": kind, "label": title, "source": url}
    cli = cli_events.get(kind)
    if cli:
        rule["cli_source"] = cli["source"]
    app_types = " ".join(rows.get("支持的应用类型", ()))
    if "Custom App" not in app_types and "Store App" in app_types:
        rule["excluded"] = "custom_app_unsupported"
        return rule
    if kind == "app_ticket":
        rule["excluded"] = "credential_event"
        return rule
    if cli and "excluded" in cli:
        rule["excluded"] = cli["excluded"]
        return rule
    if kind in CALENDAR_SUBSCRIPTIONS:
        rule["excluded"] = "user_subscription"
        rule["identity_source"] = (
            "https://open.feishu.cn/document/server-docs/calendar-v4/" + CALENDAR_SUBSCRIPTIONS[kind]
        )
        return rule
    # CLI scopes are preflight checks for `event consume`, which can also
    # make extra API calls. Use the documented scopes for the original frame.
    groups = permissions_from_doc(rows, content)
    if groups:
        rule["scopes"] = groups
    callback = "回调类型" in rows
    if cli and callback != cli.get("callback", False):
        raise RuntimeError(f"Conflicting Lark CLI subscription type for {kind}")
    if callback:
        rule["callback"] = True

    documented = set(scope_codes(" ".join(rows.get("字段权限要求", ()))))
    field_groups = {}
    for line in content.splitlines():
        match = ROW.match(line)
        if not match or not FIELD_PERMISSIONS.search(match[2]):
            continue
        key = match[1].strip("` ")
        if not FIELD_NAME.fullmatch(key):
            continue
        scopes = tuple(scope_codes(match[2]))
        if scopes:
            alternatives = "满足任一" in match[2] or len(scopes) == 1
            required = [scopes] if alternatives else [(scope,) for scope in scopes]
            field_groups.setdefault(key.lower(), set()).update(required)
            documented.difference_update(scopes)
    # These event pages declare the user ID permission in the summary and
    # describe the property as user_id without repeating the permission.
    if "contact:user.employee_id:readonly" in documented and "user_id" in rows:
        scope = "contact:user.employee_id:readonly"
        field_groups.setdefault("user_id", set()).add((scope,))
        documented.remove(scope)
    paths = documented_event_field_paths(kind, content, rows, field_groups)
    if paths:
        rule["field_paths"] = paths
    return rule


def route_field_permissions(content, route, fields_text):
    fields = set(route.get("fields", ()))
    documented = set(scope_codes(fields_text))
    request_fields = []
    json_filters = JSON_SEARCH_FILTER_SCOPES.get((route["method"], route["path"]), {})
    heading = ""
    for line in content.splitlines():
        if line.startswith("#"):
            heading = line.strip()
        if "字段权限要求" not in line or line.lstrip("| ").startswith("字段权限要求"):
            continue
        conditional = list(QUERY_FIELD_CONDITION.finditer(line)) if heading == "### 查询参数" else []
        columns = line.strip().strip("|").split("|", 3)
        name = columns[0].strip().strip("`")
        field_scopes = scope_codes(line.split("字段权限要求", 1)[1])
        if conditional and len(columns) == 4 and FIELD_NAME.fullmatch(name):
            triggers = {match[1] for match in conditional}
            values = sorted(set(QUERY_ENUM.findall(columns[3])))
            default = QUERY_DEFAULT.search(columns[3])
            requirement = columns[2].strip()
            required = requirement == "是"
            if (len(triggers) == 1 and len(field_scopes) == 1 and triggers <= set(values) and
                    (required or (requirement == "否" and default and default[1] in values))):
                value, = triggers
                rule = {"in": "query", "name": name, "value": value, "values": values, "scope": field_scopes[0]}
                if required:
                    rule["required"] = True
                else:
                    rule["default"] = default[1]
                request_fields.append(rule)
                continue
        if (heading == "### 请求体" and len(columns) == 4 and columns[2].strip() == "否" and
                len(field_scopes) == 1 and json_filters.get(name) == field_scopes[0]):
            request_fields.append({"in": "json", "name": name, "scope": field_scopes[0]})
            continue
        fields.update(field_scopes)

    # The overview repeats field scopes without their conditions. Keep the
    # scope in fields when another row or the CLI response schema declares it.
    fields.update(documented - {rule["scope"] for rule in request_fields})
    route.pop("fields", None)
    if fields:
        route["fields"] = sorted(fields)
    if request_fields:
        route["request_fields"] = sorted(request_fields, key=lambda rule: (rule["in"], rule["name"], rule["scope"]))


def route_from_doc(url, content, cli_routes):
    rows = table_rows(RESPONSE.split(content, maxsplit=1)[0])
    if "http url" not in rows or "http method" not in rows:
        return None
    method = rows["http method"][0].strip("`")
    target = urlsplit(rows["http url"][0].strip("`"))
    if target.hostname not in ("open.feishu.cn", "open.larksuite.com"):
        return None
    if method not in METHODS or not PATH.fullmatch(target.path):
        return None
    path = target.path.rstrip("/")
    path = re.sub(r"/:(\w+)", r"/{\1}", path)
    route = {"method": method, "path": path, "source": url}
    cli = cli_routes.get(route_key(route))
    if cli:
        route = {**cli, "path": path, "documentation": url}
    auth = re.sub(r"https?://[^\s)<]+", "", " ".join(rows.get("authorization", []) + rows.get("凭证要求", [])))
    token_types = set(AUTH.findall(auth))
    application_types = " ".join(rows.get("支持的应用类型", ()))
    if is_credential_route(route):
        excluded = "credential_or_grant"
    elif "Store App" in application_types and "Custom App" not in application_types:
        excluded = "store_app_only"
    elif cli and "excluded" in cli:
        excluded = cli["excluded"]
    elif not cli and token_types and "tenant_access_token" not in token_types:
        excluded = "tenant_token_unsupported"
    else:
        groups = cli.get("scopes") if cli else permissions_from_doc(rows, content)
        if (method, path) == ("POST", "/open-apis/message/v4/batch_send"):
            groups = BATCH_SEND_SCOPES
        fields_text = " ".join(rows.get("字段权限要求", ()))
        excluded = None
        if groups:
            route["scopes"] = groups
        route_field_permissions(content, route, fields_text)
    if excluded:
        route.pop("scopes", None)
        route.pop("fields", None)
        route["excluded"] = excluded
    if target.path.endswith("/"):
        route["trailing_slash"] = True
    return route


def route_key(route):
    return route["method"], re.sub(r"{\w+}", "{}", route["path"])


APP_GRANT_KEYS = {route_key({"method": method, "path": path}) for method, path in APP_GRANT_ROUTES}


def is_credential_route(route):
    return route["path"].startswith(CREDENTIAL_PREFIXES) or route_key(route) in APP_GRANT_KEYS


def cli_scope_groups(method):
    # requiredScopes is a conjunction. For other methods scopes are alternatives.
    required = set(method.get("requiredScopes", ()))
    alternatives = set(method.get("scopes", ()))
    if any(not re.fullmatch(SCOPE_CODE, scope) for scope in required | alternatives):
        raise RuntimeError(f"Invalid Lark CLI scope for {method['id']}")
    if required:
        return [] if required & USER_SCOPES else [sorted(required)]
    return [[scope] for scope in sorted(alternatives - USER_SCOPES)]


def cli_field_scopes(fields):
    for field in fields.values():
        for annotation in field.get("annotations", ()):
            if annotation.startswith("lark:data:"):
                yield CLI_FIELD_SCOPES[annotation.removeprefix("lark:data:")]
        yield from cli_field_scopes(field.get("properties", {}))


def cli_methods(resources, prefix):
    for name, resource in resources.items():
        resource_path = f"{prefix}.{name}"
        for method_name, method in resource.get("methods", {}).items():
            yield f"{resource_path}.{method_name}", method
        yield from cli_methods(resource.get("resources", {}), resource_path)


def read_cli_routes(read, pool):
    root = CLI_RAW + CLI_CATALOG
    manifest = json.loads(read(root + "manifest.json"))
    services = manifest["services"]
    if manifest["schema_version"] != 1 or not services:
        raise RuntimeError("Unsupported Lark CLI catalog manifest")
    routes = {}
    for entry, content in zip(services, pool.map(read, (root + entry["file"] for entry in services))):
        data = content.encode("utf-8")
        if len(data) != entry["size"] or hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise RuntimeError(f"Lark CLI catalog checksum mismatch: {entry['file']}")
        service = json.loads(content)
        for command, method in cli_methods(service["resources"], service["name"]):
            path = service["servicePath"].rstrip("/") + "/" + method["path"].lstrip("/")
            if method["httpMethod"] not in METHODS or not PATH.fullmatch(path):
                raise RuntimeError(f"Invalid Lark CLI method or path: {method['httpMethod']} {path}")
            path = re.sub(r"/:(\w+)", r"/{\1}", path)
            route = {"method": method["httpMethod"], "path": path.rstrip("/"),
                     "source": CLI_SOURCE + CLI_CATALOG + entry["file"], "cli_method": command}
            if path.endswith("/"):
                route["trailing_slash"] = True
            if is_credential_route(route):
                route["excluded"] = "credential_or_grant"
            elif method.get("accessTokens") and "tenant" not in method["accessTokens"]:
                route["excluded"] = "tenant_token_unsupported"
            else:
                if groups := cli_scope_groups(method):
                    route["scopes"] = groups
                fields = sorted(set(cli_field_scopes(method.get("responseBody", {}))))
                if fields:
                    route["fields"] = fields
            key = route_key(route)
            if key in routes:
                raise RuntimeError(f"Duplicate Lark CLI route: {key}")
            routes[key] = route
    return routes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path)
    args = parser.parse_args()
    if args.cache:
        args.cache.mkdir(parents=True, exist_ok=True)
    read = make_reader(args.cache)
    routes = {}
    events = {}
    extra_docs = Path(__file__).with_name("feishu-permission-docs.txt")
    cli_events = read_cli_events(read)
    with ThreadPoolExecutor(16) as pool:
        cli_routes = read_cli_routes(read, pool)
        modules = sorted(links(read(INDEX), "txt"))
        documents = {url for module in pool.map(read, modules) for url in links(module, "md")}
        documents.update(line for line in extra_docs.read_text().splitlines() if line.startswith("https://open.feishu.cn/"))
        documents = sorted(documents)
        missing = 0
        for doc, content in zip(documents, pool.map(read, documents)):
            if not content:
                missing += 1
            event = event_from_doc(doc, content, cli_events)
            if event:
                key = event["type"]
                existing = events.setdefault(key, event)
                # Keep the selected document's paths with its source. Alternate
                # versions of a document can show different optional fields.
                if {k: v for k, v in existing.items() if k not in ("label", "source", "field_paths")} != {
                    k: v for k, v in event.items() if k not in ("label", "source", "field_paths")
                }:
                    raise RuntimeError(f"Conflicting event policy: {existing} / {event}")
            route = route_from_doc(doc, content, cli_routes)
            if route is None:
                continue
            key = route_key(route)
            existing = routes.get(key)
            if existing is None:
                routes[key] = route
            elif {k: v for k, v in existing.items() if k not in ("path", "source", "documentation")} != {
                k: v for k, v in route.items() if k not in ("path", "source", "documentation")
            }:
                raise RuntimeError(f"Conflicting policy for {key}: {existing} / {route}")
    routes = cli_routes | routes
    add_cli_message_batch_get(routes)
    for method, path, doc, chat_target in COT_ROUTES:
        route = {"method": method, "path": path, "source": COT_DOCS + doc,
                 "scopes": [["im:message"], ["im:message:send_as_bot"]]}
        routes.setdefault(route_key(route), route)["chat_target"] = chat_target
    if ("POST", "/open-apis/im/v2/chats/search") not in routes:
        raise RuntimeError("Missing Feishu v2 chat search policy")
    events = cli_events | events
    add_cli_subscriptions(routes, cli_events)
    allowed = sum("excluded" not in route for route in routes.values())
    event_count = sum("excluded" not in rule for rule in events.values())
    if allowed < 1000 or event_count < 150:
        raise RuntimeError(f"Incomplete Feishu catalog: {allowed} HTTP routes and {event_count} events from {len(documents)} documents")
    write_catalog(OUTPUT, (routes[key] for key in sorted(routes, key=lambda key: (key[1], key[0]))))
    write_catalog(EVENT_OUTPUT, (events[key] for key in sorted(events)))
    print(f"{allowed} tenant routes, {event_count} event/callback types, {missing} unavailable documents")


def write_catalog(output, entries):
    rows = ["  " + json.dumps(entry, ensure_ascii=False, separators=(",", ":")) for entry in entries]
    output.write_text("[\n" + ",\n".join(rows) + "\n]\n")


if __name__ == "__main__":
    main()
