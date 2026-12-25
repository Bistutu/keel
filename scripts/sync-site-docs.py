#!/usr/bin/env python3
"""Generate site/docs-data.js from Keel's canonical Markdown docs.

Usage:
  python3 scripts/sync-site-docs.py          # write site/docs-data.js
  python3 scripts/sync-site-docs.py --check  # exit 1 if out of sync or warnings? (exit 1 on drift)

Uses Python 3 stdlib only. Output is deterministic (no timestamps).
"""

from __future__ import annotations

import argparse
import hashlib
import html as html_lib
import json
import pathlib
import posixpath
import re
import sys
import unicodedata

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT_PATH = ROOT / "site" / "docs-data.js"
REPO_URL = "https://github.com/Bistutu/keel"
REPO_BRANCH = "main"

GROUPS = [
    {"id": "start", "label": "Start", "labelZh": "入门"},
    {"id": "reference", "label": "Reference", "labelZh": "参考"},
    {"id": "operations", "label": "Operations", "labelZh": "运维与项目"},
]

# Ordered catalog of canonical docs rendered inside site/docs.html.
DOC_SPECS = [
    {
        "id": "overview",
        "group": "start",
        "sourcePath": "docs/README.md",
        "title": "Documentation Index",
        "titleZh": "文档总览",
        "summary": "Navigate Keel guides, references, and operations docs by task.",
        "summaryZh": "按使用场景索引 Keel 的安装指南、参考手册与运维文档。",
    },
    {
        "id": "getting-started",
        "group": "start",
        "sourcePath": "docs/GETTING_STARTED.md",
        "title": "Getting Started",
        "titleZh": "快速开始",
        "summary": "Install Keel, run doctor, start the server, and set up your first site and MCP agent.",
        "summaryZh": "安装 Keel、运行环境自检、启动服务，并配置首个站点与 MCP Agent。",
    },
    {
        "id": "configuration",
        "group": "start",
        "sourcePath": "docs/CONFIGURATION.md",
        "title": "Configuration",
        "titleZh": "配置参考",
        "summary": "CLI flags, environment variables, data directory layout, drivers, and reverse proxy configs.",
        "summaryZh": "CLI 参数、环境变量、数据目录结构、驱动选择与反向代理配置。",
    },
    {
        "id": "architecture",
        "group": "reference",
        "sourcePath": "docs/ARCHITECTURE.md",
        "title": "Architecture",
        "titleZh": "架构设计",
        "summary": "Package layout, mutation pipeline, SHA-256 drift detection, vault crypto, and PTY design.",
        "summaryZh": "包结构、变更流水线、SHA-256 漂移检测、密钥库加密与 PTY 实现。",
    },
    {
        "id": "api",
        "group": "reference",
        "sourcePath": "docs/API.md",
        "title": "HTTP API",
        "titleZh": "HTTP API",
        "summary": "REST, SSE, and WebSocket endpoints, authentication, payloads, responses, and error codes.",
        "summaryZh": "REST、SSE 与 WebSocket 接口路径、鉴权、请求参数、响应与错误码。",
    },
    {
        "id": "mcp",
        "group": "reference",
        "sourcePath": "docs/MCP.md",
        "title": "MCP Integration",
        "titleZh": "MCP 接入",
        "summary": "Tools, resources, URI templates, prompts, scopes, client configs, and proposal workflow.",
        "summaryZh": "工具、资源、URI 模板、Prompt、权限作用域、客户端配置与审批回滚流程。",
    },
    {
        "id": "security",
        "group": "reference",
        "sourcePath": "docs/SECURITY.md",
        "title": "Security",
        "titleZh": "安全模型",
        "summary": "Authentication, vault and KEELENC2 encryption, SSRF and path guards, firewall safety, and threat model.",
        "summaryZh": "鉴权、密钥库与 KEELENC2 加密、SSRF 与路径隔离、防火墙保护与威胁模型。",
    },
    {
        "id": "operations",
        "group": "operations",
        "sourcePath": "docs/OPERATIONS.md",
        "title": "Operations Runbook",
        "titleZh": "运维手册",
        "summary": "Systemd and Docker deployment, upgrades, encrypted backups, drift handling, alerts, and Git sync.",
        "summaryZh": "Systemd/Docker 部署、升级回滚、加密备份恢复、漂移处理、告警与 Git 同步。",
    },
    {
        "id": "troubleshooting",
        "group": "operations",
        "sourcePath": "docs/TROUBLESHOOTING.md",
        "title": "Troubleshooting & FAQ",
        "titleZh": "故障排查与 FAQ",
        "summary": "Diagnostics with keel doctor, common fixes by subsystem, and frequently asked questions.",
        "summaryZh": "使用 keel doctor 排查、各子系统常见问题处理与高频问答。",
    },
    {
        "id": "changelog",
        "group": "operations",
        "sourcePath": "CHANGELOG.md",
        "title": "Changelog",
        "titleZh": "更新日志",
        "summary": "Release history and notable changes across Keel versions.",
        "summaryZh": "各版本的变更记录与功能演进。",
    },
    {
        "id": "zh-readme",
        "group": "operations",
        "sourcePath": "README_ZH.md",
        "title": "中文简介 (README_ZH)",
        "titleZh": "中文简介",
        "summary": "Chinese overview of Keel, capabilities, install commands, and CLI quick reference.",
        "summaryZh": "Keel 中文总览、核心功能、安装命令与 CLI 速查。",
    },
]

FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
HEADING_RE = re.compile(r"^(#{1,4})\s+(.+?)\s*#*\s*$")
MD_LINK_RE = re.compile(r"(!?)\[([^\]]*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
HTML_IMG_RE = re.compile(
    r"<img\b([^>]*)>",
    re.IGNORECASE,
)
HTML_ATTR_RE = re.compile(r'([a-zA-Z_:][\w:.-]*)\s*=\s*"([^"]*)"')
HTML_SINGLE_ATTR_RE = re.compile(r"([a-zA-Z_:][\w:.-]*)\s*=\s*'([^']*)'")
RAW_HTML_SRC_RE = re.compile(r'(\bsrc\s*=\s*["\'])(\./)?(?:docs/)?assets/([^"\']+)(["\'])')


def slugify(text: str) -> str:
    """Create a deterministic Unicode-safe heading slug matching site/docs.js."""
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    s = re.sub(r"<[^>]+>", "", s)
    s = re.sub(r"[`*_~]", "", s)
    s = s.strip().lower().replace("\t", " ")
    out: list[str] = []
    for ch in s:
        cat = unicodedata.category(ch)
        if cat[0] in ("L", "N") or ch in (" ", "_", "-"):
            out.append(ch)
    s = "".join(out)
    s = re.sub(r"\s+", "-", s.strip())
    s = re.sub(r"-{2,}", "-", s)
    return s.strip("-") or "section"


def strip_html_comments(text: str) -> str:
    return re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)


def extract_attr(attrs: str, name: str) -> str:
    for m in HTML_ATTR_RE.finditer(attrs):
        if m.group(1).lower() == name:
            return html_lib.unescape(m.group(2))
    for m in HTML_SINGLE_ATTR_RE.finditer(attrs):
        if m.group(1).lower() == name:
            return html_lib.unescape(m.group(2))
    return ""


def convert_html_blocks_for_portal(text: str) -> str:
    """Convert README-style centered HTML headers & screenshot tables into clean Markdown."""
    # Remove HTML comments
    text = strip_html_comments(text)

    def convert_centered_div(match: re.Match[str]) -> str:
        inner = match.group(1).strip()
        # Screenshot gallery table: pull <img> and <sub> captions cleanly
        if "<table" in inner.lower() and "<img" in inner.lower():
            imgs = []
            for img_m in HTML_IMG_RE.finditer(inner):
                attrs = img_m.group(1)
                src = extract_attr(attrs, "src")
                alt = extract_attr(attrs, "alt") or "Screenshot"
                imgs.append((src, alt))
            subs = [
                re.sub(r"<[^>]+>", "", s).strip()
                for s in re.findall(r"<sub\b[^>]*>(.*?)</sub>", inner, re.IGNORECASE | re.DOTALL)
            ]
            lines = []
            for idx, (src, alt) in enumerate(imgs):
                caption = subs[idx] if idx < len(subs) and subs[idx] else alt
                lines.append(f"![{caption}]({src})")
            return "\n\n".join(lines) + "\n"

        # Hero centered block: drop decorative logo/badges HTML tags, keep headings/links/text
        cleaned_lines: list[str] = []
        for raw_line in inner.splitlines():
            line = raw_line.strip()
            if not line:
                cleaned_lines.append("")
                continue
            if re.fullmatch(r"<img\b[^>]*>", line, re.IGNORECASE):
                continue
            if re.fullmatch(r"(?:\[!\[[^\]]*\]\([^)]+\)\]\([^)]+\)\s*)+", line):
                continue
            line = re.sub(r"</?(?:p|div|sub|center)\b[^>]*>", "", line, flags=re.IGNORECASE)
            cleaned_lines.append(line)
        return "\n".join(cleaned_lines).strip() + "\n"

    # Only transform top-level <div align="center"> blocks outside code fences
    parts: list[str] = []
    pos = 0
    for m in re.finditer(r'<div\s+align=["\']center["\']\s*>(.*?)</div>', text, re.IGNORECASE | re.DOTALL):
        # Skip if inside an odd number of ``` fences before match
        prefix = text[: m.start()]
        if len(re.findall(r"^\s*```", prefix, re.MULTILINE)) % 2 == 1:
            continue
        parts.append(text[pos : m.start()])
        parts.append(convert_centered_div(m))
        pos = m.end()
    parts.append(text[pos:])
    return "".join(parts)


def rewrite_asset_url(url: str) -> str:
    """Rewrite docs/assets/* or ./docs/assets/* to ./assets/* for site/docs.html."""
    if re.match(r"^(?:https?:|mailto:|data:|#)", url, re.IGNORECASE):
        return url
    normalized = url.lstrip("./")
    if normalized.startswith("docs/assets/"):
        return "./assets/" + normalized[len("docs/assets/") :]
    if normalized.startswith("assets/"):
        return "./assets/" + normalized[len("assets/") :]
    if normalized.startswith("site/assets/"):
        return "./assets/" + normalized[len("site/assets/") :]
    return url


def transform_markdown(raw: str, source_path: str) -> tuple[str, list[dict[str, object]]]:
    """Normalize asset URLs outside code fences and extract heading metadata."""
    text = raw.replace("\r\n", "\n").replace("\r", "\n")
    text = convert_html_blocks_for_portal(text)

    # Check if docs/assets rewrite is needed for markdown links/images
    source_dir = posixpath.dirname(source_path)
    lines = text.split("\n")
    out_lines: list[str] = []
    headings: list[dict[str, object]] = []
    seen_slugs: dict[str, int] = {}

    in_fence = False
    fence_char = ""
    fence_len = 0

    for line in lines:
        fm = FENCE_RE.match(line)
        if fm:
            marker = fm.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len and line.strip() == marker:
                in_fence = False
                fence_char = ""
                fence_len = 0
            out_lines.append(line)
            continue

        if in_fence:
            out_lines.append(line)
            continue

        # Rewrite inline asset image references (e.g. ./docs/assets/x.png -> ./assets/x.png)
        def repl_md_link(m: re.Match[str]) -> str:
            bang, label, target = m.group(1), m.group(2), m.group(3)
            if bang == "!":
                new_target = rewrite_asset_url(target)
                # Resolve relative image path from source_dir if not yet normalized
                if not re.match(r"^(?:https?:|data:|\./assets/)", new_target, re.IGNORECASE):
                    resolved = posixpath.normpath(posixpath.join(source_dir, target)) if source_dir else posixpath.normpath(target)
                    if resolved.startswith("docs/assets/"):
                        new_target = "./assets/" + resolved[len("docs/assets/") :]
                    elif resolved.startswith("site/assets/"):
                        new_target = "./assets/" + resolved[len("site/assets/") :]
                return f"![{label}]({new_target})"
            return m.group(0)

        new_line = MD_LINK_RE.sub(repl_md_link, line)
        new_line = RAW_HTML_SRC_RE.sub(r"\1./assets/\3\4", new_line)

        hm = HEADING_RE.match(new_line)
        if hm:
            level = len(hm.group(1))
            raw_title = hm.group(2).strip()
            clean_title = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", raw_title)
            clean_title = re.sub(r"<[^>]+>", "", clean_title)
            clean_title = re.sub(r"[`*_~]", "", clean_title).strip()
            base_slug = slugify(raw_title)
            count = seen_slugs.get(base_slug, 0)
            seen_slugs[base_slug] = count + 1
            slug = base_slug if count == 0 else f"{base_slug}-{count}"
            headings.append({"level": level, "text": clean_title, "slug": slug})

        out_lines.append(new_line)

    result = "\n".join(out_lines).strip() + "\n"
    return result, headings


def validate_links(docs: list[dict[str, object]]) -> list[str]:
    """Validate relative .md links, image assets, and internal anchors across bundled docs."""
    warnings: list[str] = []
    by_source = {str(d["sourcePath"]): d for d in docs}
    slugs_by_source = {
        str(d["sourcePath"]): {str(h["slug"]) for h in d["headings"]}  # type: ignore[index]
        for d in docs
    }

    for doc in docs:
        src = str(doc["sourcePath"])
        src_dir = posixpath.dirname(src)
        md = str(doc["markdown"])
        in_fence = False
        fence_char = ""
        fence_len = 0

        for lineno, line in enumerate(md.split("\n"), start=1):
            fm = FENCE_RE.match(line)
            if fm:
                marker = fm.group(1)
                if not in_fence:
                    in_fence = True
                    fence_char = marker[0]
                    fence_len = len(marker)
                elif marker[0] == fence_char and len(marker) >= fence_len and line.strip() == marker:
                    in_fence = False
                continue
            if in_fence:
                continue

            for m in MD_LINK_RE.finditer(line):
                bang, _label, raw_target = m.group(1), m.group(2), m.group(3)
                if re.match(r"^(?:https?:|mailto:|data:)", raw_target, re.IGNORECASE):
                    continue

                # Strip query if any
                path_part, _, frag = raw_target.partition("#")
                path_part = path_part.split("?", 1)[0]

                if bang == "!":
                    if path_part.startswith("./assets/"):
                        asset_file = ROOT / "site" / path_part[2:]
                        if not asset_file.is_file():
                            warnings.append(f"{src}:{lineno}: missing image asset '{raw_target}' ({asset_file.relative_to(ROOT)})")
                    else:
                        resolved = posixpath.normpath(posixpath.join(src_dir, path_part)) if src_dir else posixpath.normpath(path_part)
                        if not (ROOT / resolved).is_file():
                            warnings.append(f"{src}:{lineno}: missing image '{raw_target}'")
                    continue

                # Intra-doc anchor
                if not path_part:
                    if frag:
                        norm_frag = slugify(frag)
                        target_slugs = slugs_by_source.get(src, set())
                        if frag not in target_slugs and norm_frag not in target_slugs:
                            warnings.append(f"{src}:{lineno}: broken anchor '#{frag}'")
                    continue

                # Relative file link
                resolved = posixpath.normpath(posixpath.join(src_dir, path_part)) if src_dir else posixpath.normpath(path_part)
                target_file = ROOT / resolved
                if not target_file.exists():
                    warnings.append(f"{src}:{lineno}: broken relative link '{raw_target}' -> '{resolved}'")
                    continue

                if frag and resolved in by_source:
                    norm_frag = slugify(frag)
                    target_slugs = slugs_by_source.get(resolved, set())
                    if frag not in target_slugs and norm_frag not in target_slugs:
                        warnings.append(f"{src}:{lineno}: broken cross-doc anchor '{raw_target}' -> '{resolved}#{frag}'")

    return warnings


def js_safe_json(obj: object) -> str:
    s = json.dumps(obj, ensure_ascii=False, indent=2)
    # Prevent accidental </script> breakout and ES2018 line separator issues
    s = s.replace("</", r"<\/")
    s = s.replace("\u2028", r"\u2028").replace("\u2029", r"\u2029")
    return s


def validate_doc_coverage(specs: list[dict[str, str]]) -> list[str]:
    """Detect docs/*.md files that exist on disk but are missing from DOC_SPECS."""
    warnings: list[str] = []
    docs_dir = ROOT / "docs"
    if not docs_dir.is_dir():
        return warnings
    registered = {spec["sourcePath"] for spec in specs}
    for md_file in sorted(docs_dir.glob("*.md")):
        rel = md_file.relative_to(ROOT).as_posix()
        if rel not in registered:
            warnings.append(f"orphaned doc file not listed in DOC_SPECS: {rel}")
    return warnings


def validate_asset_parity() -> list[str]:
    """Verify docs/assets and site/assets contain identical files and byte contents."""
    warnings: list[str] = []
    docs_assets = ROOT / "docs" / "assets"
    site_assets = ROOT / "site" / "assets"
    if not docs_assets.is_dir():
        warnings.append("missing directory: docs/assets")
        return warnings
    if not site_assets.is_dir():
        warnings.append("missing directory: site/assets")
        return warnings

    def collect(base: pathlib.Path) -> dict[str, pathlib.Path]:
        found: dict[str, pathlib.Path] = {}
        for p in sorted(base.rglob("*")):
            if p.is_file() and not p.name.startswith("."):
                found[p.relative_to(base).as_posix()] = p
        return found

    doc_map = collect(docs_assets)
    site_map = collect(site_assets)

    for rel, src_path in doc_map.items():
        dst_path = site_map.get(rel)
        if dst_path is None:
            warnings.append(f"asset missing in site/assets: {rel}")
            continue
        src_hash = hashlib.sha256(src_path.read_bytes()).hexdigest()
        dst_hash = hashlib.sha256(dst_path.read_bytes()).hexdigest()
        if src_hash != dst_hash:
            warnings.append(f"asset content mismatch between docs/assets/{rel} and site/assets/{rel}")

    for rel in site_map:
        if rel not in doc_map:
            warnings.append(f"extra asset in site/assets not present in docs/assets: {rel}")

    return warnings


def build_bundle() -> tuple[str, list[dict[str, object]], list[str]]:
    docs: list[dict[str, object]] = []
    warnings: list[str] = []

    warnings.extend(validate_doc_coverage(DOC_SPECS))
    warnings.extend(validate_asset_parity())

    for spec in DOC_SPECS:
        src_rel = spec["sourcePath"]
        src_file = ROOT / src_rel
        if not src_file.is_file():
            warnings.append(f"skipping missing doc source: {src_rel}")
            continue
        raw = src_file.read_text(encoding="utf-8")
        markdown, headings = transform_markdown(raw, src_rel)
        docs.append(
            {
                "id": spec["id"],
                "group": spec["group"],
                "title": spec["title"],
                "titleZh": spec["titleZh"],
                "summary": spec["summary"],
                "summaryZh": spec["summaryZh"],
                "sourcePath": src_rel,
                "filename": pathlib.PurePosixPath(src_rel).name,
                "headings": headings,
                "markdown": markdown,
            }
        )

    warnings.extend(validate_links(docs))

    # Build deterministic sourcePath -> doc id lookup so site/docs.js can rewrite relative .md links.
    source_map = {str(d["sourcePath"]): str(d["id"]) for d in docs}
    meta = {
        "repoUrl": REPO_URL,
        "branch": REPO_BRANCH,
        "groups": GROUPS,
        "sourceMap": source_map,
    }

    output = (
        "/* Auto-generated by scripts/sync-site-docs.py — do not edit manually. */\n"
        f"window.KEEL_DOCS_META = {js_safe_json(meta)};\n"
        f"window.KEEL_DOCS = {js_safe_json(docs)};\n"
    )
    return output, docs, warnings


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync canonical Keel Markdown docs into site/docs-data.js")
    parser.add_argument("--check", action="store_true", help="Exit non-zero if site/docs-data.js is out of sync")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if link or missing-file warnings are found")
    args = parser.parse_args()

    output, docs, warnings = build_bundle()

    for w in warnings:
        print(f"WARN: {w}", file=sys.stderr)

    if args.check:
        if not OUT_PATH.is_file():
            print(f"FAIL: {OUT_PATH.relative_to(ROOT)} does not exist; run python3 scripts/sync-site-docs.py", file=sys.stderr)
            return 1
        current = OUT_PATH.read_text(encoding="utf-8")
        if current != output:
            print(f"FAIL: {OUT_PATH.relative_to(ROOT)} is out of sync; run python3 scripts/sync-site-docs.py", file=sys.stderr)
            return 1
        if args.strict and warnings:
            print(f"FAIL: {len(warnings)} warning(s) found under --strict", file=sys.stderr)
            return 1
        print(f"OK: {OUT_PATH.relative_to(ROOT)} is up to date ({len(docs)} docs, {len(warnings)} warning(s))")
        return 0

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(output, encoding="utf-8")
    size_kb = len(output.encode("utf-8")) / 1024.0
    print(f"Wrote {OUT_PATH.relative_to(ROOT)} ({len(docs)} docs, {size_kb:.1f} KiB, {len(warnings)} warning(s))")
    if args.strict and warnings:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
