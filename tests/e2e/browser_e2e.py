#!/usr/bin/env python3
"""Comprehensive real-Chrome E2E, UX, Motion, A11y & Soak suite for Keel.

Uses installed Python Playwright + system Google Chrome against either:
  - an already-running Keel server (`--url http://127.0.0.1:8090`), or
  - a self-contained local simulation harness (`simdaemon.go` + `scripts/sim-shims/` + `keel serve`).

Zero npm dependencies; stdlib + Playwright only.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from playwright.sync_api import BrowserContext, Page, sync_playwright

REPO_ROOT = Path(__file__).resolve().parents[2]
ADMIN_USER = "admin"
ADMIN_PASS = "StrongPass!2026"

CJK_RE = re.compile(r"[\u4e00-\u9fff]")
RAW_KEY_RE = re.compile(
    r"\b(?:nav_[a-z]+|att_[a-z_]+|doctor\.check_[a-z_]+|site\.[a-zA-Z]+|fw\.[a-zA-Z]+|common\.[a-zA-Z]+)\b"
)


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_for_http_ok(url: str, timeout_s: float = 20.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if resp.status == 200:
                    return
        except Exception as exc:  # noqa: BLE001
            last_err = exc
        time.sleep(0.15)
    raise RuntimeError(f"Timed out waiting for {url} (last error: {last_err})")


def wait_for_file(path: Path, timeout_s: float = 20.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if path.is_file() and path.stat().st_size > 2:
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                pass
        time.sleep(0.1)
    raise RuntimeError(f"Timed out waiting for readiness JSON {path}")


class LocalKeelHarness:
    """Builds keel (if needed), launches simdaemon + PATH shims + keel serve, and cleans up."""

    def __init__(self, keel_bin: str | None = None) -> None:
        self._keel_bin_override = keel_bin
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self._procs: list[subprocess.Popen[bytes]] = []
        self.base_url: str = ""
        self.endpoints: dict[str, str] = {}
        self.tmp_path: Path | None = None

    def start(self) -> str:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="keel-browser-e2e-")
        tmp = Path(self._tmpdir.name)
        self.tmp_path = tmp

        if self._keel_bin_override:
            keel_bin = Path(self._keel_bin_override).resolve()
        else:
            keel_bin = tmp / "keel"
            subprocess.run(
                ["go", "build", "-o", str(keel_bin), "./cmd/keel"],
                cwd=REPO_ROOT,
                check=True,
            )

        # Build & launch local simdaemon (fake Docker Unix socket, S3, ACME/DNS, Webhook, Probes)
        sim_bin = tmp / "simdaemon"
        subprocess.run(
            ["go", "build", "-o", str(sim_bin), "./internal/testsim/simdaemon.go"],
            cwd=REPO_ROOT,
            check=True,
        )
        docker_sock = tmp / "docker.sock"
        ready_json = tmp / "sim-endpoints.json"
        sim_log = open(tmp / "simdaemon.log", "wb")
        sim_proc = subprocess.Popen(
            [str(sim_bin), "--docker-sock", str(docker_sock), "--ready-file", str(ready_json)],
            cwd=REPO_ROOT,
            stdout=sim_log,
            stderr=subprocess.STDOUT,
        )
        self._procs.append(sim_proc)
        self.endpoints = wait_for_file(ready_json, timeout_s=15.0)

        # Launch real keel serve wired to sim-shims + fake Docker Unix socket
        port = pick_free_port()
        self.base_url = f"http://127.0.0.1:{port}"
        data_dir = tmp / "data"
        sim_state = tmp / "sim-state"
        sim_state.mkdir(parents=True, exist_ok=True)
        shims_dir = REPO_ROOT / "scripts" / "sim-shims"

        env = os.environ.copy()
        env["PATH"] = f"{shims_dir}:{env.get('PATH', '')}"
        env["DOCKER_HOST"] = f"unix://{docker_sock}"
        env["KEEL_SIM_STATE_DIR"] = str(sim_state)
        env["KEEL_SIM_TRACE"] = str(tmp / "sim-trace.jsonl")

        keel_log = open(tmp / "keel.log", "wb")
        keel_proc = subprocess.Popen(
            [
                str(keel_bin),
                "serve",
                "--data",
                str(data_dir),
                "--addr",
                f"127.0.0.1:{port}",
                "--allow-shell",
            ],
            cwd=REPO_ROOT,
            env=env,
            stdout=keel_log,
            stderr=subprocess.STDOUT,
        )
        self._procs.append(keel_proc)
        wait_for_http_ok(f"{self.base_url}/healthz", timeout_s=20.0)
        return self.base_url

    def stop(self) -> None:
        for proc in reversed(self._procs):
            if proc.poll() is None:
                try:
                    proc.send_signal(signal.SIGTERM)
                    proc.wait(timeout=4.0)
                except Exception:  # noqa: BLE001
                    proc.kill()
                    proc.wait(timeout=2.0)
        self._procs.clear()
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None


class TelemetryGuard:
    """Captures console errors, uncaught page errors, HTTP 404/5xx, and CSP violations."""

    def __init__(self, page: Page) -> None:
        self.console_errors: list[str] = []
        self.page_errors: list[str] = []
        self.bad_responses: list[str] = []
        self.page = page

        page.on("console", self._on_console)
        page.on("pageerror", self._on_pageerror)
        page.on("response", self._on_response)

    def _on_console(self, msg: Any) -> None:
        if msg.type == "error":
            self.console_errors.append(msg.text)

    def _on_pageerror(self, err: Any) -> None:
        self.page_errors.append(str(err))

    def _on_response(self, resp: Any) -> None:
        status = int(resp.status)
        if status >= 500 or status == 404:
            self.bad_responses.append(f"{status} {resp.request.method} {resp.url}")

    def csp_violations(self) -> list[dict[str, Any]]:
        try:
            return self.page.evaluate("() => window.__keelCSPViolations || []")
        except Exception:  # noqa: BLE001
            return []

    def assert_clean(self, stage: str) -> None:
        csp = self.csp_violations()
        problems: list[str] = []
        if self.console_errors:
            problems.append(f"console.error ({len(self.console_errors)}): {self.console_errors[:5]}")
        if self.page_errors:
            problems.append(f"pageerror ({len(self.page_errors)}): {self.page_errors[:5]}")
        if self.bad_responses:
            problems.append(f"HTTP 404/5xx ({len(self.bad_responses)}): {self.bad_responses[:5]}")
        if csp:
            problems.append(f"CSP violations ({len(csp)}): {csp[:5]}")
        if problems:
            raise AssertionError(f"[{stage}] Browser telemetry failed:\n  - " + "\n  - ".join(problems))


def step(name: str) -> None:
    print(f"  [PASS] {name}", flush=True)


def wait_view_ready(page: Page, timeout_ms: int = 10000) -> None:
    page.wait_for_function(
        """() => {
            const root = document.getElementById('view-root');
            if (!root) return false;
            if (root.querySelector('.skel')) return false;
            return root.innerText.trim().length > 0;
        }""",
        timeout=timeout_ms,
    )
    page.wait_for_timeout(120)


def check_page_invariants(
    page: Page,
    label: str,
    *,
    expect_en_no_cjk: bool = False,
    check_overflow: bool = True,
) -> dict[str, Any]:
    metrics = page.evaluate(
        """() => {
            const isVisible = (el) => {
                if (!el || el.hidden) return false;
                const cs = window.getComputedStyle(el);
                if (cs.display === 'none' || cs.visibility === 'hidden' || cs.opacity === '0') return false;
                const r = el.getBoundingClientRect();
                return r.width > 0 && r.height > 0;
            };
            const visibleH1s = [...document.querySelectorAll('h1')].filter(isVisible).map((h) => h.innerText.trim());
            const topbarH1s = document.querySelectorAll('header.topbar h1').length;
            const text = document.body.innerText || '';
            const hasObjHTML = text.includes('[object HTML') || text.includes('[object Object]');
            const scrollW = document.documentElement.scrollWidth;
            const innerW = window.innerWidth;
            const landmarks = {
                header: !!document.querySelector('header'),
                nav: !!document.querySelector('nav'),
                main: !!document.querySelector('main'),
            };
            const unnamedIconBtns = [...document.querySelectorAll('button.btn-icon')].filter((b) => {
                if (!isVisible(b)) return false;
                const aria = (b.getAttribute('aria-label') || '').trim();
                const title = (b.getAttribute('title') || '').trim();
                const txt = (b.innerText || '').trim();
                return !aria && !title && !txt;
            }).length;
            return {
                visibleH1s,
                topbarH1s,
                hasObjHTML,
                scrollW,
                innerW,
                landmarks,
                unnamedIconBtns,
                textSample: text,
                domNodes: document.querySelectorAll('*').length,
            };
        }"""
    )

    assert metrics["topbarH1s"] == 0, f"[{label}] header.topbar must not contain <h1>"
    assert len(metrics["visibleH1s"]) == 1, (
        f"[{label}] expected exactly 1 visible <h1>, got {len(metrics['visibleH1s'])}: {metrics['visibleH1s']}"
    )
    assert not metrics["hasObjHTML"], f"[{label}] leaked [object HTML...]/[object Object] in body text!"
    assert all(metrics["landmarks"].values()), f"[{label}] missing ARIA landmarks: {metrics['landmarks']}"
    assert metrics["unnamedIconBtns"] == 0, f"[{label}] found {metrics['unnamedIconBtns']} icon buttons without accessible name"
    if check_overflow:
        assert metrics["scrollW"] <= metrics["innerW"] + 2, (
            f"[{label}] horizontal overflow detected: scrollWidth={metrics['scrollW']} > innerWidth={metrics['innerW']}"
        )

    raw_keys = RAW_KEY_RE.findall(metrics["textSample"])
    assert not raw_keys, f"[{label}] untranslated raw i18n keys leaked: {raw_keys[:5]}"
    if expect_en_no_cjk:
        # Ignore explicit language-switch button label ("中文")
        cleaned = metrics["textSample"].replace("中文", "")
        cjk = CJK_RE.findall(cleaned)
        assert not cjk, f"[{label}] CJK characters leaked in EN mode: {''.join(cjk[:12])}"

    return metrics


def maybe_screenshot(page: Page, screenshots_dir: Path | None, name: str) -> None:
    if screenshots_dir is None:
        return
    screenshots_dir.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(screenshots_dir / name), full_page=False)


def run_browser_e2e(
    base_url: str,
    *,
    chrome_path: str | None,
    headed: bool,
    timeout_ms: int,
    screenshots_dir: Path | None,
) -> None:
    launch_kwargs: dict[str, Any] = {
        "headless": not headed,
        "args": ["--no-sandbox", "--disable-dev-shm-usage"],
    }
    if chrome_path and Path(chrome_path).is_file():
        launch_kwargs["executable_path"] = chrome_path

    with sync_playwright() as p:
        browser = p.chromium.launch(**launch_kwargs)
        context: BrowserContext = browser.new_context(
            viewport={"width": 1440, "height": 900},
            locale="en-US",
            color_scheme="light",
        )
        context.add_init_script(
            """
            window.__keelCSPViolations = [];
            window.addEventListener('securitypolicyviolation', (e) => {
              window.__keelCSPViolations.push({
                violatedDirective: e.violatedDirective,
                blockedURI: e.blockedURI,
                sourceFile: e.sourceFile,
              });
            });
            """
        )
        page = context.new_page()
        page.set_default_timeout(timeout_ms)
        guard = TelemetryGuard(page)

        try:
            # =========================================================
            # Stage 1: First-run Setup / Login & Reload Persistence
            # =========================================================
            page.goto(base_url, wait_until="domcontentloaded")
            page.wait_for_selector("#auth-form, #sidebar")

            if page.locator("#auth-form").is_visible():
                page.fill("#au-user", ADMIN_USER)
                page.fill("#au-pass", ADMIN_PASS)
                if page.locator("#au-pass2").is_visible():
                    page.fill("#au-pass2", ADMIN_PASS)
                page.click("#au-submit")
                page.wait_for_selector("#sidebar")

            wait_view_ready(page)

            # Force EN locale cleanly for deterministic assertions
            if page.locator("html").get_attribute("lang") != "en":
                page.click("#btn-lang")
                page.wait_for_function("() => document.documentElement.lang === 'en'")
                wait_view_ready(page)

            # Reload page -> session cookie persists without showing auth screen
            page.reload(wait_until="domcontentloaded")
            page.wait_for_selector("#sidebar")
            wait_view_ready(page)
            assert page.locator("#topbar-title").evaluate("el => el.tagName") == "SPAN"
            check_page_invariants(page, "overview-initial", expect_en_no_cjk=True)
            maybe_screenshot(page, screenshots_dir, "01-overview-desktop-light.png")
            step("Stage 1: First-run setup, reload persistence & single <h1> topbar")

            # Enable allow_shell in settings so interactive xterm.js PTY WebSocket is active
            page.evaluate(
                """async () => {
                    const stResp = await fetch('/api/v1/auth/status', { credentials: 'same-origin' });
                    const st = (await stResp.json()).data;
                    const curResp = await fetch('/api/v1/settings', { credentials: 'same-origin' });
                    const cur = (await curResp.json()).data;
                    cur.allow_shell = true;
                    const putResp = await fetch('/api/v1/settings', {
                        method: 'PUT',
                        credentials: 'same-origin',
                        headers: { 'Content-Type': 'application/json', 'X-Keel-CSRF': st.csrf_token },
                        body: JSON.stringify(cur),
                    });
                    if (!putResp.ok) throw new Error('enable allow_shell failed: ' + putResp.status);
                }"""
            )

            # =========================================================
            # Stage 2: Sidebar Collapse Persistence, Theme, i18n, Reduced Motion
            # =========================================================
            page.click("#btn-collapse")
            page.wait_for_function("() => document.getElementById('app').classList.contains('is-collapsed')")
            assert page.locator("#btn-collapse").get_attribute("aria-expanded") == "false"

            # Reload while collapsed -> #btn-collapse MUST still be visible & clickable (P0 fix!)
            page.reload(wait_until="domcontentloaded")
            page.wait_for_selector("#sidebar")
            wait_view_ready(page)
            assert page.evaluate("() => document.getElementById('app').classList.contains('is-collapsed')")
            btn_box = page.locator("#btn-collapse").bounding_box()
            assert btn_box is not None and btn_box["width"] >= 20 and btn_box["height"] >= 20, (
                f"Collapsed #btn-collapse must remain visible & clickable, got box={btn_box}"
            )
            page.click("#btn-collapse")
            page.wait_for_function("() => !document.getElementById('app').classList.contains('is-collapsed')")
            assert page.locator("#btn-collapse").get_attribute("aria-expanded") == "true"

            # Theme toggle Dark -> Light -> verify persistence
            page.click("#btn-theme")
            page.wait_for_function("() => document.documentElement.dataset.theme === 'dark'")
            maybe_screenshot(page, screenshots_dir, "02-overview-desktop-dark.png")
            page.reload(wait_until="domcontentloaded")
            page.wait_for_selector("#sidebar")
            wait_view_ready(page)
            assert page.evaluate("() => document.documentElement.dataset.theme") == "dark"
            page.click("#btn-theme")
            page.wait_for_function("() => document.documentElement.dataset.theme === 'light'")

            # Live EN <-> ZH switch without wiping shell
            page.click("#btn-lang")
            page.wait_for_function("() => document.documentElement.lang === 'zh-CN'")
            wait_view_ready(page)
            assert CJK_RE.search(page.locator("#sidebar").inner_text()), "ZH mode should render Chinese nav labels"
            page.click("#btn-lang")
            page.wait_for_function("() => document.documentElement.lang === 'en'")
            wait_view_ready(page)

            # prefers-reduced-motion: reduce emulation -> modal opens & closes cleanly without hanging
            page.emulate_media(reduced_motion="reduce")
            page.keyboard.press("Control+k")
            page.wait_for_selector("#cmdk-in")
            page.keyboard.press("Escape")
            page.wait_for_function("() => document.querySelectorAll('.modal-backdrop').length === 0")
            page.emulate_media(reduced_motion="no-preference")
            step("Stage 2: Sidebar collapse P0 fix, Dark/Light theme, EN/ZH i18n & reduced-motion modal")

            # =========================================================
            # Stage 3: All 15 Primary Views + Legacy & Deep-Link Aliases
            # =========================================================
            primary_routes = [
                "overview",
                "overview?tab=processes",
                "overview?tab=topology",
                "overview?tab=probes",
                "logs",
                "sites",
                "containers",
                "apps",
                "databases",
                "services",
                "files",
                "terminal",
                "firewall",
                "security",
                "automation",
                "plans",
                "alerts",
                "settings",
            ]
            for route in primary_routes:
                page.evaluate("(r) => { window.location.hash = '#/' + r; }", route)
                wait_view_ready(page)
                check_page_invariants(page, f"route:{route}", expect_en_no_cjk=True)

            # Verify legacy & cross-view alias canonicalization
            alias_expectations = [
                ("docker", "#/containers?tab=containers"),
                ("stacks", "#/containers?tab=stacks"),
                ("processes", "#/overview?tab=processes"),
                ("topology", "#/overview?tab=topology"),
                ("security?tab=hosts", "#/security"),
                ("alerts?tab=rules&type=probe_down&target=e2e-probe", "#/alerts?tab=rules"),
            ]
            for alias, expected_prefix in alias_expectations:
                page.evaluate("(a) => { window.location.hash = '#/' + a; }", alias)
                wait_view_ready(page)
                cur_hash = page.evaluate("() => window.location.hash")
                assert cur_hash.startswith(expected_prefix), (
                    f"Alias '#/{alias}' expected hash prefix '{expected_prefix}', got '{cur_hash}'"
                )
                # Close any auto-opened deep-link modal cleanly before next alias
                if page.locator(".modal-backdrop").count() > 0:
                    page.keyboard.press("Escape")
                    page.wait_for_function("() => document.querySelectorAll('.modal-backdrop').length === 0")

            step(f"Stage 3: All {len(primary_routes)} primary views/tabs & {len(alias_expectations)} alias routes verified")

            # =========================================================
            # Stage 4: Interactive End-to-End Workflows
            # =========================================================
            # 4A. Sites: sites?action=new auto-opens drawer -> create site -> verify <=3 primary btns + overflow
            page.evaluate("() => { window.location.hash = '#/sites?action=new'; }")
            page.wait_for_selector("#f-name")
            page.fill("#f-name", "e2e-blog")
            page.fill("#f-domains", "blog.e2e.test")
            page.fill("#f-upstream", "http://127.0.0.1:9000")
            page.click("#modal-root [data-fm-submit]")
            page.wait_for_function("() => document.querySelectorAll('.modal-backdrop').length === 0")
            page.wait_for_function("() => document.getElementById('view-root').innerText.includes('e2e-blog')")
            row_btns = page.evaluate(
                """() => {
                    const row = [...document.querySelectorAll('#view-root tbody tr')].find((r) => r.innerText.includes('e2e-blog'));
                    if (!row) return null;
                    const directBtns = [...row.querySelectorAll('td:last-child > .action-group > button, td:last-child > .row > button')].length;
                    const hasOverflow = !!row.querySelector('.overflow-trigger');
                    return { directBtns, hasOverflow };
                }"""
            )
            assert row_btns and row_btns["hasOverflow"] and row_btns["directBtns"] <= 3, (
                f"Sites row restraint check failed: {row_btns}"
            )
            page.locator("#view-root tbody tr .overflow-trigger").first.click()
            page.wait_for_selector('.overflow-popover:not([hidden]) [role="menuitem"]')
            pop_check = page.evaluate(
                """() => {
                    const pop = document.querySelector('.overflow-popover:not([hidden])');
                    if (!pop) return null;
                    const r = pop.getBoundingClientRect();
                    const card = pop.closest('.card');
                    const cardOverflow = card ? window.getComputedStyle(card).overflow : 'visible';
                    return { w: r.width, h: r.height, top: r.top, bottom: r.bottom, innerH: window.innerHeight, cardOverflow };
                }"""
            )
            assert pop_check and pop_check["w"] >= 100 and pop_check["h"] >= 40, f"Overflow popover collapsed/clipped: {pop_check}"
            assert pop_check["bottom"] <= pop_check["innerH"] + 2, f"Overflow popover clipped off viewport: {pop_check}"
            page.keyboard.press("Escape")
            step("Stage 4A: Sites action=new drawer, create, <=3 button restraint & unclipped overflow menu")

            # 4B. Docker Explorer (fake Docker Unix socket) & docker run Converter (no [object HTMLButtonElement])
            page.evaluate("() => { window.location.hash = '#/containers?tab=containers'; }")
            wait_view_ready(page)
            page.wait_for_function("() => document.getElementById('view-root').innerText.includes('keel-demo-web-1')")
            page.click('[data-tab="import"]')
            page.wait_for_selector("#run-cmd")
            page.fill("#run-cmd", "docker run -d --name demo -p 127.0.0.1:8088:80 nginx:alpine")
            page.click("#run-convert-btn")
            page.wait_for_selector("#convert-copy-slot .copy-btn")
            assert "[object HTML" not in page.locator("#view-root").inner_text()
            step("Stage 4B: Docker Unix socket Explorer & docker run converter real Copy button")

            # 4C. Files: Multipart Upload with X-Keel-CSRF (P0 upload fix!)
            page.evaluate("() => { window.location.hash = '#/files'; }")
            wait_view_ready(page)
            upload_tmp = Path(tempfile.mkdtemp(prefix="keel-upload-"))
            try:
                sample_file = upload_tmp / "hello-e2e.txt"
                sample_file.write_text("Keel E2E uploaded content!\n", encoding="utf-8")
                with page.expect_response(
                    lambda r: "/api/v1/files/upload" in r.url and r.request.method == "POST"
                ) as upload_resp_info:
                    page.set_input_files("#fm-upload", str(sample_file))
                upload_resp = upload_resp_info.value
                assert upload_resp.status in (200, 201), f"File upload failed with HTTP {upload_resp.status}"
                page.wait_for_function("() => document.getElementById('view-root').innerText.includes('hello-e2e.txt')")
            finally:
                shutil.rmtree(upload_tmp, ignore_errors=True)
            step("Stage 4C: Files multipart upload with X-Keel-CSRF (HTTP 200/201)")

            # 4D. Terminal: xterm.js WebSocket + Ctrl+K Focus Guard + Global Command Palette Search
            page.evaluate("() => { window.location.hash = '#/terminal?tab=pty'; }")
            wait_view_ready(page)
            page.wait_for_selector("#pty-xterm .xterm-helper-textarea", timeout=10000)
            page.locator("#pty-xterm .xterm-helper-textarea").focus()
            page.keyboard.press("Control+k")
            page.wait_for_timeout(150)
            assert page.locator("#cmdk-in").count() == 0, "Ctrl+K must NOT open Command Palette when xterm is focused"

            # Blur terminal -> Ctrl+K opens Command Palette & searches e2e-blog
            page.click("#topbar-title")
            page.keyboard.press("Control+k")
            page.wait_for_selector("#cmdk-in")
            page.fill("#cmdk-in", "e2e-blog")
            page.wait_for_function(
                "() => (document.getElementById('cmdk-list')?.innerText || '').includes('e2e-blog')",
                timeout=5000,
            )
            page.keyboard.press("Escape")
            page.wait_for_function("() => document.querySelectorAll('.modal-backdrop').length === 0")
            step("Stage 4D: Terminal xterm.js Ctrl+K focus guard & Command Palette live search")

            # 4E. Firewall: default_inbound select + Add rule formModal + Preview diff
            page.evaluate("() => { window.location.hash = '#/firewall'; }")
            wait_view_ready(page)
            page.wait_for_selector("#fw-default-in")
            page.select_option("#fw-default-in", "deny")
            page.click("#fw-add-rule")
            page.wait_for_selector("#fw-m-port")
            page.fill("#fw-m-port", "8443")
            page.fill("#fw-m-comment", "e2e-https")
            page.click("#modal-root [data-fm-submit]")
            page.wait_for_function("() => document.querySelectorAll('.modal-backdrop').length === 0")
            page.click("#fw-preview-btn")
            page.wait_for_selector("#fw-preview-area .diff-shell")
            # Clear unsaved firewall changes by reloading cleanly before further navigation
            page.evaluate("() => { window.onbeforeunload = null; }")
            page.reload(wait_until="domcontentloaded")
            page.wait_for_selector("#sidebar")
            wait_view_ready(page)
            step("Stage 4E: Firewall default_inbound, formModal rule add & diff preview")

            # 4F. Shared MCP Connect Card on both #/plans?tab=mcp and #/settings?tab=tokens
            for mcp_route in ("plans?tab=mcp", "settings?tab=tokens"):
                page.evaluate("(r) => { window.location.hash = '#/' + r; }", mcp_route)
                wait_view_ready(page)
                page.wait_for_selector('[data-mcp-client="codex"]')
                page.click('[data-mcp-client="codex"]')
                page.wait_for_function(
                    "() => (document.getElementById('view-root')?.innerText || '').includes('[mcp_servers.keel]')"
                )
            step("Stage 4F: Shared MCP Connect card verified on #/plans?tab=mcp & #/settings?tab=tokens")

            # 4G. Audit Search Focus Retention (P0 fix: typing past 260ms debounce preserves focus!)
            page.evaluate("() => { window.location.hash = '#/alerts?tab=audit'; }")
            wait_view_ready(page)
            page.wait_for_selector("#aud-act")
            page.locator("#aud-act").focus()
            page.keyboard.type("site", delay=30)
            page.wait_for_timeout(450)
            active_id = page.evaluate("() => document.activeElement?.id || ''")
            assert active_id == "aud-act", f"Audit search lost focus after debounce: activeElement.id={active_id!r}"
            step("Stage 4G: Audit search #aud-act retains focus past 260ms debounce")

            # =========================================================
            # Stage 5: Mobile Viewport (390x844) & Touch/Overflow Audit
            # =========================================================
            page.set_viewport_size({"width": 390, "height": 844})
            page.evaluate("() => { window.location.hash = '#/overview'; }")
            wait_view_ready(page)
            page.click("#btn-menu")
            page.wait_for_function("() => document.getElementById('sidebar').classList.contains('open')")
            page.locator("#sidebar-scrim").click(position={"x": 350, "y": 400})
            page.wait_for_function("() => !document.getElementById('sidebar').classList.contains('open')")
            page.wait_for_timeout(250)
            maybe_screenshot(page, screenshots_dir, "03-overview-mobile.png")

            for mroute in ("overview", "sites", "containers", "files", "firewall", "plans", "settings"):
                page.evaluate("(r) => { window.location.hash = '#/' + r; }", mroute)
                wait_view_ready(page)
                check_page_invariants(page, f"mobile:{mroute}", expect_en_no_cjk=True, check_overflow=True)
            page.set_viewport_size({"width": 1440, "height": 900})
            step("Stage 5: Mobile 390x844 drawer toggle & zero horizontal overflow across 7 views")

            # =========================================================
            # Stage 6: Multi-Cycle DOM & JS Heap Stability Soak (8 x 3 = 24 mounts)
            # =========================================================
            cdp = context.new_cdp_session(page)
            cdp.send("Performance.enable")
            soak_routes = ["overview", "sites", "containers", "databases", "files", "firewall", "plans", "alerts"]

            def sample_metrics() -> dict[str, float]:
                raw = cdp.send("Performance.getMetrics")["metrics"]
                by_name = {m["name"]: float(m["value"]) for m in raw}
                by_name["DOMQueryAll"] = float(page.evaluate("() => document.querySelectorAll('*').length"))
                by_name["Modals"] = float(page.evaluate("() => document.querySelectorAll('.modal-backdrop').length"))
                return by_name

            round_metrics: list[dict[str, float]] = []
            for r_idx in range(3):
                for sroute in soak_routes:
                    page.evaluate("(r) => { window.location.hash = '#/' + r; }", sroute)
                    wait_view_ready(page)
                round_metrics.append(sample_metrics())

            m1, m3 = round_metrics[0], round_metrics[2]
            assert m3["Modals"] == 0, f"Leaked modal backdrops after 24 navigations: {m3['Modals']}"
            assert m3["DOMQueryAll"] <= m1["DOMQueryAll"] * 1.5 + 150, (
                f"Runaway DOM growth across soak rounds: r1={m1['DOMQueryAll']} -> r3={m3['DOMQueryAll']}"
            )
            heap1 = m1.get("JSHeapUsedSize", 0.0)
            heap3 = m3.get("JSHeapUsedSize", 0.0)
            if heap1 > 0:
                assert heap3 <= max(heap1 * 2.5, heap1 + 40 * 1024 * 1024), (
                    f"Runaway JS heap growth across soak rounds: r1={heap1/1e6:.1f}MB -> r3={heap3/1e6:.1f}MB"
                )
            step(
                f"Stage 6: 24-navigation soak stable (DOM nodes r1={int(m1['DOMQueryAll'])} -> r3={int(m3['DOMQueryAll'])}, "
                f"JS heap {heap1/1e6:.1f}MB -> {heap3/1e6:.1f}MB)"
            )

            # Final zero-error telemetry gate across the entire session
            guard.assert_clean("final")
            step("Telemetry Gate: 0 console.error, 0 pageerror, 0 CSP violations, 0 HTTP 404/5xx")

        finally:
            context.close()
            browser.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Keel real-Chrome Playwright E2E, UX, A11y & Soak suite")
    parser.add_argument("--url", default="", help="Existing Keel base URL (skips local harness launch)")
    parser.add_argument("--keel-bin", default="", help="Optional pre-built keel binary path")
    parser.add_argument("--chrome", default="/usr/bin/google-chrome", help="Path to system Google Chrome binary")
    parser.add_argument("--screenshots-dir", default="", help="Optional directory to save desktop/mobile screenshots")
    parser.add_argument("--headed", action="store_true", help="Run Chrome visibly instead of headless")
    parser.add_argument("--timeout-ms", type=int, default=15000, help="Playwright action timeout in milliseconds")
    args = parser.parse_args()

    harness: LocalKeelHarness | None = None
    base_url = args.url.strip().rstrip("/")
    screenshots_dir = Path(args.screenshots_dir) if args.screenshots_dir else None

    print("Keel Real-Chrome E2E Suite", flush=True)
    try:
        if not base_url:
            harness = LocalKeelHarness(keel_bin=args.keel_bin or None)
            base_url = harness.start()
            print(f"  [INFO] Live simulated Keel running at {base_url}", flush=True)
        run_browser_e2e(
            base_url,
            chrome_path=args.chrome or None,
            headed=args.headed,
            timeout_ms=args.timeout_ms,
            screenshots_dir=screenshots_dir,
        )
        print("ALL BROWSER E2E CHECKS PASSED.", flush=True)
        return 0
    finally:
        if harness is not None:
            harness.stop()


if __name__ == "__main__":
    sys.exit(main())
