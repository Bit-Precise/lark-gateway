"""Generate standalone user and global-admin OpenAPI documents."""

import os
import re
import tempfile
from pathlib import Path

import yaml


PROJECT = Path(__file__).resolve().parents[1]
SOURCE = PROJECT / "openapi.yaml"


class OpenApiDumper(yaml.SafeDumper):
    """Keep multiline operation descriptions readable in generated YAML."""

    def ignore_aliases(self, data):
        return True


def represent_text(dumper, value):
    style = "|" if "\n" in value else None
    return dumper.represent_scalar("tag:yaml.org,2002:str", value, style=style)


OpenApiDumper.add_representer(str, represent_text)


def component_refs(value):
    if isinstance(value, dict):
        reference = value.get("$ref")
        if isinstance(reference, str) and reference.startswith("#/components/"):
            _, _, section, name, *_ = reference.split("/")
            yield section, name
        for child in value.values():
            yield from component_refs(child)
    elif isinstance(value, list):
        for child in value:
            yield from component_refs(child)


def used_components(document, components):
    selected = {"securitySchemes": {"userOidc": components["securitySchemes"]["userOidc"]}}
    pending = list(component_refs(document))
    while pending:
        section, name = pending.pop()
        entries = selected.setdefault(section, {})
        if name in entries:
            continue
        entries[name] = components[section][name]
        pending.extend(component_refs(entries[name]))
    return selected


def write_view(spec, *, filename, title, description, path_pattern, tags, extensions):
    route = re.compile(path_pattern)
    document = {
        "openapi": spec["openapi"],
        "info": {
            **spec["info"],
            "title": title,
            "description": description,
        },
        "servers": spec["servers"],
        "tags": [tag for tag in spec["tags"] if tag["name"] in tags],
        **{extension: spec[extension] for extension in extensions},
        "paths": {path: item for path, item in spec["paths"].items() if route.match(path)},
    }
    document["components"] = used_components(document, spec["components"])
    destination = PROJECT / "docs" / filename
    serialized = yaml.dump(document, Dumper=OpenApiDumper, allow_unicode=True, sort_keys=False, width=100)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=destination.parent, delete=False) as output:
        output.write(serialized)
        temporary = Path(output.name)
    os.chmod(temporary, 0o644)
    temporary.replace(destination)


def main():
    spec = yaml.safe_load(SOURCE.read_text(encoding="utf-8"))
    write_view(
        spec,
        filename="openapi.user.yaml",
        title="lark-gateway · 普通用户 API",
        description=(
            "通过 GET /lark-gateway/api/v1/me 查看本人资料。其他接口按成员权限提供应用查询、"
            "消费者管理和审计。"
        ),
        path_pattern=r"^/lark-gateway/(?:auth/(?:login(?:/callback)?|logout)$|api/v1/(?:me$|apps(?:/|$)))",
        tags={"Identity", "Apps"},
        extensions=("x-rbac", "x-resource-lifecycle", "x-identifiers", "x-audit"),
    )
    write_view(
        spec,
        filename="openapi.admin.yaml",
        title="lark-gateway · 全局管理员 API",
        description=(
            "全局 admin 在 /lark-gateway/api/v1/admin/apps 下管理应用、消费者及其成员。"
            "通过 /lark-gateway/api/v1/admin/users 查询已登记用户，"
            "通过 /lark-gateway/api/v1/admin/websockets 查询消费者连接状态。"
            "通过 /lark-gateway/api/v1/admin/events 和 /lark-gateway/api/v1/admin/requests 查询审计。"
        ),
        path_pattern=r"^/lark-gateway/api/v1/admin/",
        tags={"Admin"},
        extensions=("x-rbac", "x-resource-lifecycle", "x-identifiers", "x-audit"),
    )


if __name__ == "__main__":
    main()
