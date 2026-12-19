#!/usr/bin/env python3
"""Build the gateway's tenant OpenAPI and event policies from public Feishu docs."""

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
OUTPUT = Path(__file__).resolve().parents[1] / "internal/gateway/feishu_permissions.json"
EVENT_OUTPUT = OUTPUT.with_name("feishu_events.json")
EVENT_ID = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*")
FIELD_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
FIELD_PERMISSIONS = re.compile(r"字段权限要求|开通以下权限才能获取|权限后才会返回|仅在接收事件的机器人具备")
LINK = r"https://open\.feishu\.cn/[^\s<>]+?\.{ext}(?=[)#\s]|$)"
PATH = re.compile(r"/open-apis/(?:[a-zA-Z0-9_.~-]+|:\w+|{\w+})(?:/(?:[a-zA-Z0-9_.~-]+|:\w+|{\w+}))*/?")
SCOPE_CODE = r"[a-z][a-zA-Z0-9_.-]*(?::[a-zA-Z0-9_.-]+)+"
SCOPE = re.compile(r"`(" + SCOPE_CODE + r")`|[（(](" + SCOPE_CODE + r")[)）]")
ROW = re.compile(r"^\s*\|?\s*([^|]+?)\s*\|\s*(.*?)\s*\|?\s*$")
RESPONSE = re.compile(r"(?m)^## (?:响应|SDK|返回|错误码)")
AUTH = re.compile(r"(?:tenant|app|user)_access_token")
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}

# The permission text ties these alternatives to the target in the request body.
# Requiring both target scopes lets the gateway keep the body opaque.
SCOPE_OVERRIDES = {
    ("POST", "/open-apis/message/v4/batch_send"): [
        [identity, "im:message:send_multi_depts", "im:message:send_multi_users"]
        for identity in ("im:message", "im:message:send_as_bot")
    ],
    ("GET", "/open-apis/helpdesk/v1/categories"): [["helpdesk:all:readonly"]],
}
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
}


# These events require an identity-specific subscription API (in particular,
# approval/v4 instances and tasks, and vc/v1 meetings take user_access_token).
USER_EVENT_PREFIXES = (
    "calendar.calendar.",
    "mail.user_mailbox.",
    "auth.user_access_token.",
    "vc.meeting.participant_meeting_",
    "vc.recording.recording_",
)
USER_EVENTS = {
    "approval.instance.status_changed_v4",
    "approval.task.status_changed_v4",
    "minutes.minute.generated_v1",
    "vc.note.generated_v1",
}


# First-party CLI definitions cover these application-capable subscriptions
# whose API and event pages are absent from the public Markdown index.
CLI_EVENT_SOURCE = "https://github.com/larksuite/cli/blob/ed1250820a5838b150a94488a8ecde50a0bdf009/events/"
CLI_SUBSCRIPTIONS = (
    ("board.whiteboard.updated_v1", "画板内容变更", "board:whiteboard:node:read", "whiteboard", (
        "/open-apis/board/v1/whiteboards/{whiteboard_id}/subscribe",
        "/open-apis/board/v1/whiteboards/{whiteboard_id}/unsubscribe",
    )),
    ("task.task.update_user_access_v2", "任务变更", "task:task:read", "task", (
        "/open-apis/task/v2/task_v2/task_subscription",
    )),
)


def add_cli_subscriptions(routes, events):
    for kind, label, scope, module, paths in CLI_SUBSCRIPTIONS:
        groups = [[scope]]
        events.setdefault(kind, {
            "type": kind, "label": label, "scopes": groups,
            "source": f"{CLI_EVENT_SOURCE}{module}/register.go",
        })
        for path in paths:
            route = {"method": "POST", "path": path, "scopes": groups,
                     "source": f"{CLI_EVENT_SOURCE}{module}/preconsume.go"}
            routes.setdefault(route_key(route), route)


def make_reader(cache):
    def read(url):
        file = cache / hashlib.sha256(url.encode()).hexdigest() if cache else None
        if file and file.exists():
            return file.read_text()
        parts = urlsplit(url)
        target = urlunsplit(parts._replace(path=quote(parts.path, safe="/:%()+")))
        for attempt in range(3):
            try:
                with urlopen(target, timeout=15) as response:
                    content = response.read().decode("utf-8")
                if file:
                    file.write_text(content)
                return content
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


def event_from_doc(url, content):
    if not re.search(r"(?m)^\s*\|?\s*(?:事件类型|回调类型)\s*\|", content):
        return None
    rows = table_rows(content)
    event = rows.get("事件类型") or rows.get("回调类型") or []
    kind = event[0].strip("` ") if event else ""
    if not EVENT_ID.fullmatch(kind):
        return None
    title = next((line[2:].strip() for line in content.splitlines() if line.startswith("# ")), kind)
    rule = {"type": kind, "label": title, "source": url}
    if "Custom App" not in " ".join(rows.get("支持的应用类型", ())):
        rule["excluded"] = "custom_app_unsupported"
        return rule
    if kind.startswith(USER_EVENT_PREFIXES) or kind in USER_EVENTS:
        rule["excluded"] = "user_subscription"
        return rule
    if kind == "app_ticket":
        rule["excluded"] = "credential_event"
        return rule
    groups = permissions_from_doc(rows, content)
    if not groups:
        rule["excluded"] = "permission_metadata_missing"
        return rule
    rule["scopes"] = groups
    if "回调类型" in rows:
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
    if field_groups:
        rule["fields"] = {key: sorted(groups) for key, groups in sorted(field_groups.items())}
    if documented:
        rule["required_fields"] = sorted(documented)
    return rule


def route_from_doc(url, content):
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
    auth = re.sub(r"https?://[^\s)<]+", "", " ".join(rows.get("authorization", ())))
    application_types = " ".join(rows.get("支持的应用类型", ()))
    if path.startswith(CREDENTIAL_PREFIXES) or (method, path) in APP_GRANT_ROUTES:
        route["excluded"] = "credential_or_grant"
    elif "tenant_access_token" not in AUTH.findall(auth):
        route["excluded"] = "tenant_token_unsupported"
    elif "Store App" in application_types and "Custom App" not in application_types:
        route["excluded"] = "store_app_only"
    else:
        groups = SCOPE_OVERRIDES.get((method, path)) or permissions_from_doc(rows, content)
        fields_text = " ".join(rows.get("字段权限要求", ()))
        inline_fields = [
            line.split("字段权限要求", 1)[1]
            for line in content.splitlines()
            if "字段权限要求" in line and not line.lstrip("| ").startswith("字段权限要求")
        ]
        fields = scope_codes("\n".join([fields_text, *inline_fields]))
        if not groups or fields_text and not scope_codes(fields_text):
            route["excluded"] = "permission_metadata_missing"
        else:
            route["scopes"] = groups
            if fields:
                route["fields"] = fields
    if target.path.endswith("/"):
        route["trailing_slash"] = True
    return route


def route_key(route):
    return route["method"], re.sub(r"{\w+}", "{}", route["path"])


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
    with ThreadPoolExecutor(16) as pool:
        modules = sorted(links(read(INDEX), "txt"))
        documents = {url for module in pool.map(read, modules) for url in links(module, "md")}
        documents.update(line for line in extra_docs.read_text().splitlines() if line.startswith("https://open.feishu.cn/"))
        documents = sorted(documents)
        missing = 0
        for doc, content in zip(documents, pool.map(read, documents)):
            if not content:
                missing += 1
            event = event_from_doc(doc, content)
            if event:
                key = event["type"]
                existing = events.setdefault(key, event)
                if {k: v for k, v in existing.items() if k not in ("label", "source")} != {
                    k: v for k, v in event.items() if k not in ("label", "source")
                }:
                    raise RuntimeError(f"Conflicting event policy: {existing} / {event}")
            route = route_from_doc(doc, content)
            if route is None:
                continue
            key = route_key(route)
            existing = routes.get(key)
            if existing is None:
                routes[key] = route
            elif {k: v for k, v in existing.items() if k not in ("path", "source")} != {
                k: v for k, v in route.items() if k not in ("path", "source")
            }:
                raise RuntimeError(f"Conflicting policy for {key}: {existing} / {route}")
    add_cli_subscriptions(routes, events)
    allowed = sum("scopes" in route for route in routes.values())
    event_count = sum("scopes" in rule for rule in events.values())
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
