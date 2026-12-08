# SPDX-License-Identifier: MIT
"""ShopGuard Storefront CI Gate runner for GitHub Actions & CLI.

Scans Shopify theme repositories and staging HTML/URLs for:
  1. All 38 breaking March 1, 2027 Shopify asyncLoad ScriptTag apps
  2. March 31, 2027 lemonsqueezy.com/checkout sunset links
  3. WCAG 2.1 AA defects & baseline regression checks
  4. GMC price/currency mismatches, JSON-LD errors & template placeholders

Zero copyleft dependencies (stdlib + bs4 + cryptography + requests).
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass, field
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sys
from typing import Any, Callable, Sequence
from urllib.parse import parse_qs, urlsplit

from bs4 import BeautifulSoup, Tag
import requests


_THIS_DIR = Path(__file__).resolve().parent
_PARENT_DIR = _THIS_DIR.parent
for _candidate in (str(_THIS_DIR), str(_PARENT_DIR)):
    if _candidate not in sys.path:
        sys.path.insert(0, _candidate)

from license_gate import (  # noqa: E402
    POLAR_CHECKOUT_URL,
    POLAR_ORGANIZATION_ID,
    LicenseDecision,
    evaluate_license_gate,
)
from sarif_utils import (  # noqa: E402
    GateFinding,
    build_sarif_log,
    should_fail_gate,
    write_github_outputs,
    write_sarif_file,
    write_step_summary,
)


TOOL_NAME = "ShopGuard Storefront CI Gate"
TOOL_VERSION = "1.0.0"
TOOL_URI = "https://github.com/marketplace?type=actions"

SCRIPTTAG_SUNSET_DATE = "2027-03-01"
SCRIPTTAG_SUNSET_LABEL = "March 1, 2027"
LEMONSQUEEZY_SUNSET_DATE = "2027-03-31"
LEMONSQUEEZY_SUNSET_LABEL = "March 31, 2027"

SKIP_DIRS: frozenset[str] = frozenset({
    ".git",
    "node_modules",
    ".venv",
    "__pycache__",
    ".pytest_cache",
})
SCAN_EXTENSIONS: frozenset[str] = frozenset({
    ".liquid",
    ".html",
    ".htm",
    ".js",
    ".css",
    ".scss",
    ".json",
    ".md",
})

# ---------------------------------------------------------------------------
# 1. Shopify ScriptTag (asyncLoad) March 1, 2027 Sunset Engine (All 38 Apps)
# ---------------------------------------------------------------------------

ASYNCLOAD_ARRAY_RE = re.compile(
    r"function\s+asyncLoad\s*\(\s*\)\s*\{.*?(?:var|let|const)\s+urls\s*=\s*\[(.*?)\]\s*;",
    re.DOTALL | re.IGNORECASE,
)
QUOTED_URL_RE = re.compile(
    r"""(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)')""",
    re.DOTALL,
)
EXTENSION_ASSET_RE = re.compile(
    r"""https?://cdn\.shopify\.com/extensions/[^\s"'<>]+|//cdn\.shopify\.com/extensions/[^\s"'<>]+""",
    re.IGNORECASE,
)
LEMONSQUEEZY_CHECKOUT_RE = re.compile(
    r"""(?:https?:)?//(?:[\w-]+\.)?lemonsqueezy\.com/checkout[^\s"'<>)]*|(?<![/\w.])lemonsqueezy\.com/checkout[^\s"'<>)]*""",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ScriptTagAppRule:
    """Deterministic attribution entry for a legacy Shopify asyncLoad ScriptTag URL."""

    index: int
    raw_regex: str
    pattern: re.Pattern[str]
    app_name: str
    category: str
    migration_path: str
    slug_tokens: tuple[str, ...]


def _build_rule(
    index: int,
    raw_regex: str,
    app_name: str,
    category: str,
    *,
    migration_path: str,
    slug_tokens: tuple[str, ...],
) -> ScriptTagAppRule:
    return ScriptTagAppRule(
        index=index,
        raw_regex=raw_regex,
        pattern=re.compile(raw_regex, re.IGNORECASE),
        app_name=app_name,
        category=category,
        migration_path=migration_path,
        slug_tokens=slug_tokens,
    )


SCRIPTTAG_APP_PATTERNS: tuple[ScriptTagAppRule, ...] = (
    _build_rule(1, r"(?:static|a)\.klaviyo\.com/onsite/js/", "Klaviyo", "Email/SMS & Forms", migration_path="Theme App Extension (App Embed) + Web Pixel", slug_tokens=("klaviyo",)),
    _build_rule(2, r"(?:esm\.)?loox\.io/widget", "Loox", "Reviews & Photo UGC", migration_path="Theme App Extension (App Embed & Blocks)", slug_tokens=("loox",)),
    _build_rule(3, r"cdn\.judge\.me/", "Judge.me", "Reviews & UGC", migration_path="Theme App Extension (App Embed & Blocks)", slug_tokens=("judge", "judgeme", "jdgm")),
    _build_rule(4, r"(?:staticw2|cdn-widgetsrepository)\.yotpo\.com/", "Yotpo", "Reviews / Loyalty / SMS", migration_path="Theme App Extension (App Embed & Blocks)", slug_tokens=("yotpo",)),
    _build_rule(5, r"widget\.privy\.com/", "Privy", "Popups & Lead Capture", migration_path="Theme App Extension (App Embed)", slug_tokens=("privy",)),
    _build_rule(6, r"(?:cdn\.sweettooth\.io|js\.smile\.io)/", "Smile.io", "Loyalty & Rewards", migration_path="Theme App Extension (App Embed)", slug_tokens=("smile", "sweettooth")),
    _build_rule(7, r"(?:static\.rechargecdn\.com|cdn\.rechargeapps\.com)/", "Recharge Subscriptions", "Subscriptions", migration_path="Theme App Extension + Checkout UI Extension", slug_tokens=("recharge",)),
    _build_rule(8, r"config\.gorgias\.chat/", "Gorgias", "Support & Live Chat", migration_path="Theme App Extension (App Embed)", slug_tokens=("gorgias",)),
    _build_rule(9, r"code\.tidio\.co/", "Tidio", "Live Chat & Helpdesk", migration_path="Theme App Extension (App Embed)", slug_tokens=("tidio",)),
    _build_rule(10, r"cdn-static\.okendo\.io/", "Okendo", "Reviews & UGC", migration_path="Theme App Extension (App Embed & Blocks)", slug_tokens=("okendo",)),
    _build_rule(11, r"cdn1?\.stamped\.io/", "Stamped.io", "Reviews & Loyalty", migration_path="Theme App Extension (App Embed & Blocks)", slug_tokens=("stamped",)),
    _build_rule(12, r"(?:widget|assets)\.reviews\.io/", "Reviews.io", "Reviews & Badges", migration_path="Theme App Extension (App Embed & Blocks)", slug_tokens=("reviews.io", "reviews-io", "reviewsio")),
    _build_rule(13, r"cdn\.pagefly\.io/", "PageFly", "Page Builder", migration_path="Theme App Extension (App Blocks / Embed)", slug_tokens=("pagefly",)),
    _build_rule(14, r"lib\.getshogun\.com/", "Shogun", "Page Builder", migration_path="Theme App Extension (App Blocks / Embed)", slug_tokens=("shogun",)),
    _build_rule(15, r"cdn\.gempages\.net/", "GemPages", "Page Builder", migration_path="Theme App Extension (App Blocks / Embed)", slug_tokens=("gempages",)),
    _build_rule(16, r"(?:d10lpsik1i8c69\.cloudfront\.net/w\.js|(?:tools|w)\.luckyorange\.com/)", "Lucky Orange", "Analytics & Heatmaps", migration_path="Theme App Extension + Web Pixel", slug_tokens=("luckyorange", "lucky-orange")),
    _build_rule(17, r"(?:static|script)\.hotjar\.com/", "Hotjar", "Analytics & Heatmaps", migration_path="Theme App Extension + Web Pixel", slug_tokens=("hotjar",)),
    _build_rule(18, r"(?:www\.)?clarity\.ms/tag/", "Microsoft Clarity", "Analytics & Heatmaps", migration_path="Theme App Extension + Web Pixel", slug_tokens=("clarity",)),
    _build_rule(19, r"shopify-gtm-suite\.getelevar\.com/", "Elevar", "GTM / Server-Side CAPI", migration_path="Shopify Web Pixel + Theme App Extension", slug_tokens=("elevar",)),
    _build_rule(20, r"(?:cdn|api)\.triplewhale\.com/", "Triple Whale", "Attribution Pixel", migration_path="Shopify Web Pixel + Theme App Extension", slug_tokens=("triplewhale", "triple-whale")),
    _build_rule(21, r"(?:cdn\.attn\.tv|cdn\.attentivemobile\.com)/", "Attentive", "SMS & Sign-Up Units", migration_path="Theme App Extension + Web Pixel", slug_tokens=("attentive", "attn")),
    _build_rule(22, r"sdk\.postscript\.io/", "Postscript", "SMS & Popups", migration_path="Theme App Extension + Web Pixel", slug_tokens=("postscript",)),
    _build_rule(23, r"cdn\.omnisend\.com/", "Omnisend", "Email/SMS & Forms", migration_path="Theme App Extension + Web Pixel", slug_tokens=("omnisend",)),
    _build_rule(24, r"(?:cdn|sur)\.justuno\.com/", "Justuno", "Conversion Popups", migration_path="Theme App Extension (App Embed)", slug_tokens=("justuno",)),
    _build_rule(25, r"cdn\.cookielaw\.org/", "OneTrust / CookieLaw", "Privacy / CMP", migration_path="Theme App Extension (Customer Privacy API)", slug_tokens=("onetrust", "cookielaw")),
    _build_rule(26, r"(?:s\.pandect\.es|cdn\.pandectes\.io)/", "Pandectes GDPR", "Privacy / CMP", migration_path="Theme App Extension (Customer Privacy API)", slug_tokens=("pandectes", "pandect")),
    _build_rule(27, r"cdn\.weglot\.com/", "Weglot", "Translation", migration_path="Theme App Extension (App Embed)", slug_tokens=("weglot",)),
    _build_rule(28, r"cdn\.langify-app\.com/", "Langify", "Translation", migration_path="Theme App Extension (App Embed)", slug_tokens=("langify",)),
    _build_rule(29, r"cdn\.hextom\.com/", "Hextom", "Merchandising / Currency", migration_path="Theme App Extension (App Embed)", slug_tokens=("hextom",)),
    _build_rule(30, r"(?:[\w-]+\.)?boldapps\.net/", "Bold Commerce", "Options / Subscriptions", migration_path="Theme App Extension + Checkout UI / Functions", slug_tokens=("boldapps", "bold-commerce", "bold_")),
    _build_rule(31, r"(?:www\.)?searchserverapi\.com/", "Searchanise", "Search & Filtering", migration_path="Theme App Extension (App Embed & Blocks)", slug_tokens=("searchanise", "searchserverapi")),
    _build_rule(32, r"(?:services\.mybcapps\.com|cdn\.boostcommerce\.net)/", "Boost AI Search", "Search & Filtering", migration_path="Theme App Extension (App Embed & Blocks)", slug_tokens=("boostcommerce", "mybcapps", "boost-pfs")),
    _build_rule(33, r"cdn\.rebuyengine\.com/", "Rebuy Engine", "Smart Cart & Upsell", migration_path="Theme App Extension + Checkout UI Extension", slug_tokens=("rebuy",)),
    _build_rule(34, r"cdn\.loyaltylion\.net/", "LoyaltyLion", "Loyalty & Rewards", migration_path="Theme App Extension (App Embed)", slug_tokens=("loyaltylion",)),
    _build_rule(35, r"[\w-]+\.swymrelay\.com/", "Swym", "Wishlist / Back-in-Stock", migration_path="Theme App Extension (App Embed)", slug_tokens=("swym",)),
    _build_rule(36, r"app\.backinstock\.org/", "Back in Stock", "Back-in-Stock Alerts", migration_path="Theme App Extension (App Embed)", slug_tokens=("backinstock", "back-in-stock")),
    _build_rule(37, r"cdn\.routeapp\.io/", "Route", "Shipping Protection", migration_path="Theme App Extension + Checkout UI Extension", slug_tokens=("routeapp", "route-protection")),
    _build_rule(38, r"cdn\.refersion\.com/", "Refersion", "Affiliate Tracking", migration_path="Shopify Web Pixel (Customer Events)", slug_tokens=("refersion",)),
)


def _unescape_js_url(raw: str) -> str:
    val = (
        raw.replace(r"\/", "/")
        .replace(r"\u0026", "&")
        .replace(r"\u003d", "=")
        .replace(r"\u003D", "=")
        .replace(r"\u003f", "?")
        .replace(r"\u003F", "?")
        .replace(r"\"", '"')
        .replace(r"\'", "'")
        .strip()
    )
    if val.startswith("//"):
        val = "https:" + val
    return val


def _line_for_substring(text: str, needle: str) -> int:
    if not text or not needle:
        return 1
    idx = text.find(needle)
    if idx < 0:
        idx = text.lower().find(needle.lower())
    if idx < 0:
        return 1
    return text.count("\n", 0, idx) + 1


def extract_asyncload_scripttags(html_text: str) -> list[str]:
    """Extract legacy Shopify ScriptTag URLs from function asyncLoad() { var urls = [...]; }."""
    if not html_text:
        return []
    soup = BeautifulSoup(html_text, "html.parser")
    script_bodies = [tag.string or tag.get_text() for tag in soup.find_all("script")]
    if not script_bodies:
        script_bodies = [html_text]

    extracted: list[str] = []
    seen: set[str] = set()
    for body in script_bodies:
        if not body or "asyncload" not in body.lower():
            continue
        for arr_match in ASYNCLOAD_ARRAY_RE.finditer(body):
            for lit in QUOTED_URL_RE.finditer(arr_match.group(1)):
                raw_url = lit.group(1) if lit.group(1) is not None else (lit.group(2) or "")
                cleaned = _unescape_js_url(raw_url)
                if cleaned.startswith(("http://", "https://")) and cleaned not in seen:
                    seen.add(cleaned)
                    extracted.append(cleaned)
    return extracted


def match_scripttag_app(script_url: str) -> ScriptTagAppRule | None:
    """Match a ScriptTag URL against the 38 deterministic Shopify app patterns."""
    normalized = _unescape_js_url(script_url)
    for rule in SCRIPTTAG_APP_PATTERNS:
        if rule.pattern.search(normalized):
            return rule
    return None


def scan_scripttags_in_content(location: str, content: str) -> list[GateFinding]:
    """Scan HTML, Liquid, or JS content for asyncLoad & inline ScriptTag sunset risks."""
    findings: list[GateFinding] = []
    seen_rules: set[tuple[str, str]] = set()
    unescaped = (content or "").replace(r"\/", "/")

    ext_urls = [
        _unescape_js_url(m.group(0))
        for m in EXTENSION_ASSET_RE.finditer(unescaped)
    ]

    for url in extract_asyncload_scripttags(content):
        rule = match_scripttag_app(url)
        is_ghost = bool(
            ext_urls
            and (
                (rule is not None and any(any(tok in eu.lower() for tok in rule.slug_tokens) for eu in ext_urls))
                or rule is None
            )
        )
        sev = "HIGH" if is_ghost else "CRITICAL"
        rule_id = f"SCRIPTTAG_SUNSET_{rule.index:02d}" if rule else "SCRIPTTAG_SUNSET_UNATTRIBUTED"
        app_name = rule.app_name if rule else (urlsplit(url).hostname or "Unattributed")
        migration = rule.migration_path if rule else "Theme App Extension (App Embed) or Shopify Web Pixel"
        status_note = "Ghost/Duplicate alongside App Extension" if is_ghost else f"Active asyncLoad ScriptTag hard-breaks {SCRIPTTAG_SUNSET_LABEL}"
        line_no = _line_for_substring(content, url.replace("https://", ""))
        key = (rule_id, url)
        if key not in seen_rules:
            seen_rules.add(key)
            findings.append(
                GateFinding(
                    rule_id=rule_id,
                    severity=sev,
                    category="shopify_scripttag_sunset",
                    location=location,
                    line=line_no,
                    message=f"{app_name}: {status_note} ({url}).",
                    remediation=f"Migrate to {migration} before {SCRIPTTAG_SUNSET_DATE}.",
                    tags=("shopify", "scripttag", "sunset-2027-03-01"),
                )
            )

    # Also catch direct hardcoded legacy ScriptTag URLs in theme Liquid/JS templates
    for rule in SCRIPTTAG_APP_PATTERNS:
        for match in rule.pattern.finditer(unescaped):
            rule_id = f"SCRIPTTAG_SUNSET_{rule.index:02d}"
            if any(k[0] == rule_id for k in seen_rules):
                continue
            line_no = unescaped.count("\n", 0, match.start()) + 1
            seen_rules.add((rule_id, match.group(0)))
            findings.append(
                GateFinding(
                    rule_id=rule_id,
                    severity="CRITICAL",
                    category="shopify_scripttag_sunset",
                    location=location,
                    line=line_no,
                    message=f"{rule.app_name} legacy ScriptTag URL ({match.group(0)}) breaks {SCRIPTTAG_SUNSET_LABEL}.",
                    remediation=f"Migrate to {rule.migration_path} before {SCRIPTTAG_SUNSET_DATE}.",
                    tags=("shopify", "scripttag", "sunset-2027-03-01"),
                )
            )
            break

    return findings


def scan_lemonsqueezy_sunset(location: str, content: str) -> list[GateFinding]:
    """Flag lemonsqueezy.com/checkout sunset links ahead of March 31, 2027."""
    findings: list[GateFinding] = []
    seen_lines: set[int] = set()
    for match in LEMONSQUEEZY_CHECKOUT_RE.finditer(content or ""):
        line_no = content.count("\n", 0, match.start()) + 1
        if line_no in seen_lines:
            continue
        seen_lines.add(line_no)
        findings.append(
            GateFinding(
                rule_id="SUNSET_LEMONSQUEEZY_CHECKOUT",
                severity="HIGH",
                category="checkout_sunset",
                location=location,
                line=line_no,
                message=(
                    f"Legacy LemonSqueezy checkout link '{match.group(0)}' faces "
                    f"{LEMONSQUEEZY_SUNSET_LABEL} sunset."
                ),
                remediation=f"Migrate checkout links to Stripe or Polar.sh before {LEMONSQUEEZY_SUNSET_DATE}.",
                tags=("lemonsqueezy", "sunset-2027-03-31", "checkout"),
            )
        )
    return findings


# ---------------------------------------------------------------------------
# 2. WCAG 2.1 AA Audit & Regression Gate (from wcag_gate.py)
# ---------------------------------------------------------------------------

OVERLAY_SIGNATURES = (
    "acsbapp.com",
    "accessibe",
    "userway.org",
    "audioeye.com",
    "equalweb",
    "maxaccess",
)
CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
CSS_RULE_RE = re.compile(r"([^{}]+)\{([^{}]*)\}")
OUTLINE_SUPPRESSED_DECL_RE = re.compile(r"\boutline\s*:\s*(?:none|0(?:px|em|rem)?)\b", re.IGNORECASE)
OUTLINE_VISIBLE_DECL_RE = re.compile(r"\boutline\s*:\s*(?!none\b|0(?:px|em|rem)?\s*(?:;|!|$))[^;]+", re.IGNORECASE)
BOX_SHADOW_VISIBLE_DECL_RE = re.compile(r"\bbox-shadow\s*:\s*(?!none\b)[^;]+", re.IGNORECASE)
BORDER_VISIBLE_DECL_RE = re.compile(r"\bborder(?:-color|-width)?\s*:\s*(?!none\b|0(?:px)?\b)[^;]+", re.IGNORECASE)
BARE_FOCUS_PSEUDO_RE = re.compile(r":focus(?![-\w])", re.IGNORECASE)


def _resolve_aria_labelledby(el: Tag, soup: BeautifulSoup) -> bool:
    raw_ids = str(el.get("aria-labelledby") or "").strip()
    if not raw_ids:
        return False
    tokens = [tok for tok in raw_ids.split() if tok]
    if not tokens:
        return False
    found_any = False
    for ref_id in tokens:
        target = soup.find(id=ref_id)
        if isinstance(target, Tag):
            found_any = True
            if target.get_text(" ", strip=True) or str(target.get("aria-label") or "").strip():
                return True
    return not found_any


def _has_accessible_button_name(btn: Tag, soup: BeautifulSoup) -> bool:
    if str(btn.get("aria-label") or "").strip() or str(btn.get("title") or "").strip():
        return True
    if _resolve_aria_labelledby(btn, soup):
        return True
    for img in btn.find_all("img"):
        if str(img.get("aria-hidden") or "").lower() != "true" and str(img.get("alt") or "").strip():
            return True
    for svg in btn.find_all("svg"):
        if str(svg.get("aria-hidden") or "").lower() == "true":
            continue
        if str(svg.get("aria-label") or "").strip() or _resolve_aria_labelledby(svg, soup):
            return True
        if any(t.get_text(" ", strip=True) for t in svg.find_all(["title", "desc"])):
            return True
    visible = btn.get_text(" ", strip=True)
    return bool(visible)


def _css_has_unreplaced_focus_suppression(css_text: str) -> bool:
    cleaned = CSS_COMMENT_RE.sub("", css_text or "")
    suppressed_bare = False
    has_focus_visible = False
    for match in CSS_RULE_RE.finditer(cleaned):
        selectors = [s.strip() for s in match.group(1).split(",") if s.strip()]
        decls = match.group(2)
        has_indicator = bool(
            OUTLINE_VISIBLE_DECL_RE.search(decls)
            or BOX_SHADOW_VISIBLE_DECL_RE.search(decls)
            or BORDER_VISIBLE_DECL_RE.search(decls)
        )
        suppresses = bool(OUTLINE_SUPPRESSED_DECL_RE.search(decls))
        for sel in selectors:
            low = sel.lower()
            if ":focus-visible" in low and ":not(:focus-visible)" not in low:
                if has_indicator and not (suppresses and not BOX_SHADOW_VISIBLE_DECL_RE.search(decls)):
                    has_focus_visible = True
                continue
            if ":not(:focus-visible)" in low:
                continue
            if BARE_FOCUS_PSEUDO_RE.search(low) and suppresses:
                if not (BOX_SHADOW_VISIBLE_DECL_RE.search(decls) or BORDER_VISIBLE_DECL_RE.search(decls)):
                    suppressed_bare = True
    return suppressed_bare and not has_focus_visible


def audit_wcag_document(
    location: str,
    html_text: str,
    *,
    is_partial_snippet: bool = False,
) -> tuple[list[GateFinding], dict[str, int]]:
    """Run deterministic WCAG 2.1 AA checks on HTML/Liquid markup."""
    soup = BeautifulSoup(html_text or "", "html.parser")
    findings: list[GateFinding] = []
    lower_html = (html_text or "").lower()

    overlay = next((sig for sig in OVERLAY_SIGNATURES if sig in lower_html), None)
    if overlay:
        findings.append(
            GateFinding(
                rule_id="WCAG_OVERLAY_WIDGET",
                severity="HIGH",
                category="wcag",
                location=location,
                line=_line_for_substring(html_text, overlay),
                message=f"Accessibility overlay widget detected ({overlay}); does not remediate DOM traps.",
                remediation="Remove third-party overlay script and fix underlying DOM/ARIA semantics.",
                tags=("wcag", "a11y"),
            )
        )

    if not is_partial_snippet:
        html_tag = soup.find("html")
        if not html_tag or not str(html_tag.get("lang") or "").strip():
            findings.append(
                GateFinding(
                    rule_id="WCAG_HTML_MISSING_LANG",
                    severity="MEDIUM",
                    category="wcag",
                    location=location,
                    line=1,
                    message="Root <html> element lacks a lang attribute (WCAG 3.1.1).",
                    remediation='<html lang="{{ request.locale.iso_code }}">',
                    tags=("wcag", "a11y"),
                )
            )
        if not soup.select_one("main, [role='main']"):
            findings.append(
                GateFinding(
                    rule_id="WCAG_MISSING_MAIN_LANDMARK",
                    severity="MEDIUM",
                    category="wcag",
                    location=location,
                    line=1,
                    message="Page lacks a <main> landmark for screen-reader navigation.",
                    remediation='<main id="MainContent" role="main">...</main>',
                    tags=("wcag", "a11y"),
                )
            )
        first_link = soup.select_one("a[href]")
        has_skip = bool(
            soup.select_one("a.skip-to-content-link, a[href^='#MainContent'], a[href^='#main']")
            or (first_link and "skip" in first_link.get_text(" ", strip=True).lower())
        )
        if not has_skip:
            findings.append(
                GateFinding(
                    rule_id="WCAG_MISSING_SKIP_LINK",
                    severity="MEDIUM",
                    category="wcag",
                    location=location,
                    line=1,
                    message="Missing keyboard 'Skip to content' link at start of document (WCAG 2.4.1).",
                    remediation='<a class="visually-hidden-focusable" href="#MainContent">Skip to content</a>',
                    tags=("wcag", "a11y"),
                )
            )

    for img in soup.find_all("img"):
        if img.get("aria-hidden") == "true" or img.get("role") in {"presentation", "none"}:
            continue
        if img.get("alt") is None:
            src = str(img.get("src") or "")
            findings.append(
                GateFinding(
                    rule_id="WCAG_IMG_MISSING_ALT",
                    severity="HIGH",
                    category="wcag",
                    location=location,
                    line=_line_for_substring(html_text, src or "<img"),
                    message=f"Image missing alt attribute (WCAG 1.1.1): {src[:60] or '<img>'}.",
                    remediation='Add alt="{{ image.alt | default: product.title | escape }}".',
                    tags=("wcag", "a11y"),
                )
            )

    for btn in soup.find_all("button"):
        if not _has_accessible_button_name(btn, soup):
            findings.append(
                GateFinding(
                    rule_id="WCAG_BUTTON_UNLABELED",
                    severity="CRITICAL",
                    category="wcag",
                    location=location,
                    line=_line_for_substring(html_text, "<button"),
                    message="Interactive <button> has no accessible name (WCAG 4.1.2).",
                    remediation='Add aria-label="..." or visible text inside <button>.',
                    tags=("wcag", "a11y"),
                )
            )

    for inp in soup.find_all(["input", "select", "textarea"]):
        if inp.get("type") in {"hidden", "submit", "button", "reset"}:
            continue
        inp_id = inp.get("id")
        has_for = bool(inp_id and soup.find("label", attrs={"for": inp_id}))
        has_wrap = bool(inp.find_parent("label"))
        has_aria = bool(
            str(inp.get("aria-label") or "").strip()
            or _resolve_aria_labelledby(inp, soup)
            or str(inp.get("title") or "").strip()
        )
        if not (has_for or has_wrap or has_aria):
            name = str(inp.get("name") or inp_id or inp.name)
            findings.append(
                GateFinding(
                    rule_id="WCAG_FORM_INPUT_UNLABELED",
                    severity="HIGH",
                    category="wcag",
                    location=location,
                    line=_line_for_substring(html_text, str(name)),
                    message=f"Form control '{name}' lacks a <label> or aria-label (WCAG 1.3.1 / 3.3.2).",
                    remediation=f'Add <label for="{name}">...</label> or aria-label.',
                    tags=("wcag", "a11y"),
                )
            )

    for tag in soup.select("[tabindex]"):
        try:
            if int(str(tag.get("tabindex", "0"))) > 0:
                findings.append(
                    GateFinding(
                        rule_id="WCAG_POSITIVE_TABINDEX",
                        severity="HIGH",
                        category="wcag",
                        location=location,
                        line=_line_for_substring(html_text, f'tabindex="{tag.get("tabindex")}"'),
                        message="Positive tabindex disrupts natural keyboard focus order (WCAG 2.4.3).",
                        remediation="Replace positive tabindex with tabindex='0' or native DOM order.",
                        tags=("wcag", "a11y"),
                    )
                )
        except ValueError:
            continue

    css_chunks = [tag.string or tag.get_text() or "" for tag in soup.find_all("style")]
    if css_chunks and _css_has_unreplaced_focus_suppression("\n".join(css_chunks)):
        findings.append(
            GateFinding(
                rule_id="WCAG_FOCUS_OUTLINE_SUPPRESSED",
                severity="CRITICAL",
                category="wcag",
                location=location,
                line=_line_for_substring(html_text, "outline"),
                message="CSS suppresses :focus outline without visible :focus-visible indicator (WCAG 2.4.7).",
                remediation="Add :focus-visible { outline: 2px solid currentColor; outline-offset: 2px; }.",
                tags=("wcag", "a11y"),
            )
        )

    counts = {
        "forms": len(soup.find_all("form")),
        "buttons": len(soup.find_all("button")),
        "inputs": len(soup.find_all("input")),
    }
    return findings, counts


def check_wcag_regression(
    location: str,
    before_html: str,
    after_html: str,
    *,
    is_partial_snippet: bool = False,
) -> list[GateFinding]:
    """Emit regression findings if after_html introduces new WCAG families or loses structural elements."""
    before_findings, before_counts = audit_wcag_document(
        location, before_html, is_partial_snippet=is_partial_snippet
    )
    after_findings, after_counts = audit_wcag_document(
        location, after_html, is_partial_snippet=is_partial_snippet
    )

    regressions: list[GateFinding] = []
    for key in ("forms", "buttons", "inputs"):
        if after_counts[key] < before_counts[key]:
            regressions.append(
                GateFinding(
                    rule_id="WCAG_STRUCTURAL_REGRESSION",
                    severity="CRITICAL",
                    category="wcag_regression",
                    location=location,
                    line=1,
                    message=f"Candidate PR removed {key} ({before_counts[key]} -> {after_counts[key]}).",
                    remediation=f"Restore removed <{key[:-1]}> elements or verify intentional markup refactor.",
                    tags=("wcag", "regression"),
                )
            )

    before_c = Counter(f.rule_id for f in before_findings)
    after_c = Counter(f.rule_id for f in after_findings)
    for rule_id, cnt in sorted(after_c.items()):
        if cnt > before_c[rule_id]:
            regressions.append(
                GateFinding(
                    rule_id="WCAG_REGRESSION_INTRODUCED",
                    severity="CRITICAL",
                    category="wcag_regression",
                    location=location,
                    line=1,
                    message=f"PR introduced WCAG regression in {rule_id} ({before_c[rule_id]} -> {cnt}).",
                    remediation="Resolve the newly introduced accessibility violation before merging.",
                    tags=("wcag", "regression"),
                )
            )
    return regressions


# ---------------------------------------------------------------------------
# 3. GMC Price/Currency Mismatches & Misrepresentation (misrep_checks + gmc_audit)
# ---------------------------------------------------------------------------

PLACEHOLDER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\[(?:INSERT|LINK|YOUR|COMPANY|STORE|SHOP|EMAIL|ADDRESS|PHONE|DATE|NAME|COUNTRY|STATE|CITY|NUMBER|URL|WEBSITE)[^\]]*\]", re.IGNORECASE),
    re.compile(r"\b(?:INSERT\s+(?:YOUR|COMPANY|RETURN|ADDRESS|EMAIL|PHONE|LINK|STORE|NAME)|TODO|FIXME|LOREM\s+IPSUM)\b", re.IGNORECASE),
    re.compile(r"\b(?:example\.com|yourdomain\.com|yourstore\.com|your-store\.com|myshopify\.com/admin)\b", re.IGNORECASE),
)
LOCALIZED_PRICE_TOKEN_RE = re.compile(
    r"(?:(?:USD|EUR|GBP|CAD|AUD|NZD|CHF|SEK|NOK|DKK)|[$€£])\s*"
    r"(\d{1,3}(?:[.,\u00a0\u202f ]\d{3})+(?:[.,]\d{1,2})?|\d+(?:[.,]\d{1,2})?)"
    r"|(\d{1,3}(?:[.,\u00a0\u202f ]\d{3})+(?:[.,]\d{1,2})?|\d+[.,]\d{2})\s*"
    r"(?:(?:USD|EUR|GBP|CAD|AUD|NZD|CHF|SEK|NOK|DKK)|[$€£])"
)
GENERIC_NUMERIC_PRICE_RE = re.compile(r"(\d{1,3}(?:[.,\u00a0\u202f ]\d{3})+(?:[.,]\d{1,2})?|\d+(?:[.,]\d{1,2})?)")
SHOPIFY_CURRENCY_RE = re.compile(r"Shopify\.currency\s*=\s*\{([^}]*)\}", re.IGNORECASE | re.DOTALL)
SHOP_BASE_CURRENCY_RE = re.compile(
    r"""(?:ShopifyAnalytics\.meta\.currency|shopCurrency|["']shop_currency["'])\s*[:=]\s*["']([A-Z]{3})["']""",
    re.IGNORECASE,
)
HIDDEN_STYLE_RE = re.compile(r"(?:display\s*:\s*none|visibility\s*:\s*hidden)", re.IGNORECASE)
COMPARE_CLASS_RE = re.compile(r"(?:compare|was-price|old-price|strikethrough|visually-hidden|sr-only|price--compare)", re.IGNORECASE)
LIQUID_SHOP_CURRENCY_LD_RE = re.compile(
    r'"priceCurrency"\s*:\s*\{\{\s*shop\.currency\b', re.IGNORECASE
)


def parse_locale_price(raw_val: object, *, from_cents: bool = False) -> str | None:
    """Parse US/EU formatted prices into canonical two-decimal string."""
    if raw_val is None or isinstance(raw_val, bool):
        return None
    if isinstance(raw_val, (int, float)):
        numeric = float(raw_val) / 100.0 if from_cents else float(raw_val)
        return f"{numeric:.2f}" if numeric >= 0 else None
    raw_text = str(raw_val).strip()
    if not raw_text:
        return None
    if from_cents and re.fullmatch(r"\d+", raw_text):
        return f"{int(raw_text) / 100.0:.2f}"
    loc_match = LOCALIZED_PRICE_TOKEN_RE.search(raw_text)
    token = (loc_match.group(1) or loc_match.group(2) or "") if loc_match else (
        GENERIC_NUMERIC_PRICE_RE.search(raw_text).group(1) if GENERIC_NUMERIC_PRICE_RE.search(raw_text) else ""
    )
    token = re.sub(r"[\s\u00a0\u202f']", "", token)
    if not token:
        return None
    if "." in token and "," in token:
        normalized = token.replace(".", "").replace(",", ".") if token.rfind(",") > token.rfind(".") else token.replace(",", "")
    elif "," in token:
        parts = token.split(",")
        normalized = f"{parts[0]}.{parts[1]}" if len(parts) == 2 and len(parts[1]) in (1, 2) else "".join(parts)
    elif token.count(".") > 1:
        normalized = token.replace(".", "")
    else:
        normalized = token
    try:
        val = float(normalized)
    except ValueError:
        return None
    return f"{val:.2f}" if val >= 0 else None


def _extract_json_ld_blocks(html: str) -> list[dict[str, Any]]:
    soup = BeautifulSoup(html or "", "html.parser")
    objects: list[dict[str, Any]] = []
    for script in soup.find_all("script", attrs={"type": re.compile(r"application/ld\+json", re.I)}):
        raw = (script.string or script.get_text() or "").strip()
        if not raw:
            continue
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            continue
        stack = list(parsed) if isinstance(parsed, list) else [parsed]
        while stack:
            item = stack.pop(0)
            if not isinstance(item, dict):
                continue
            graph = item.get("@graph")
            if isinstance(graph, list):
                stack.extend(graph)
            objects.append(item)
    return objects


def _types_set(node: dict[str, Any]) -> set[str]:
    raw_t = node.get("@type", "")
    items = raw_t if isinstance(raw_t, list) else [raw_t]
    return {t.rsplit("/", 1)[-1] for t in items if isinstance(t, str)}


def _extract_schema_offers(blocks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    offers: list[dict[str, Any]] = []
    for obj in blocks:
        types = _types_set(obj)
        if types & {"Offer", "AggregateOffer"}:
            offers.append(obj)
            if isinstance(obj.get("offers"), list):
                offers.extend(o for o in obj["offers"] if isinstance(o, dict))
        if types & {"Product", "ProductGroup"}:
            raw_offers = obj.get("offers")
            if isinstance(raw_offers, dict):
                offers.append(raw_offers)
                if isinstance(raw_offers.get("offers"), list):
                    offers.extend(o for o in raw_offers["offers"] if isinstance(o, dict))
            elif isinstance(raw_offers, list):
                offers.extend(o for o in raw_offers if isinstance(o, dict))
    return offers


def _is_hidden_or_compare_price_element(el: Tag) -> bool:
    node: Tag | None = el
    while isinstance(node, Tag):
        if node.name in {"s", "del", "strike", "template", "script", "style", "noscript"}:
            return True
        if node.has_attr("hidden") or str(node.get("aria-hidden") or "").lower() == "true":
            return True
        if HIDDEN_STYLE_RE.search(str(node.get("style") or "")):
            return True
        classes = " ".join(str(c) for c in (node.get("class") or []))
        if classes and COMPARE_CLASS_RE.search(classes):
            return True
        node = node.parent if isinstance(node.parent, Tag) else None
    return False


def _infer_currency_from_text(text: str) -> str | None:
    upper = text.upper()
    for iso in ("USD", "EUR", "GBP", "CAD", "AUD"):
        if re.search(rf"\b{iso}\b", upper):
            return iso
    if "€" in text:
        return "EUR"
    if "£" in text:
        return "GBP"
    if "$" in text:
        return "USD"
    return None


def audit_gmc_content(location: str, content: str) -> list[GateFinding]:
    """Audit HTML/Liquid for GMC price/currency mismatches and unfinished placeholders."""
    findings: list[GateFinding] = []
    soup = BeautifulSoup(content or "", "html.parser")

    # 1. Static Liquid JSON-LD currency bug (shop.currency instead of cart.currency.iso_code)
    m_liq = LIQUID_SHOP_CURRENCY_LD_RE.search(content or "")
    if m_liq:
        findings.append(
            GateFinding(
                rule_id="GMC_LIQUID_STATIC_CURRENCY",
                severity="HIGH",
                category="gmc_misrepresentation",
                location=location,
                line=content.count("\n", 0, m_liq.start()) + 1,
                message="JSON-LD emits shop.currency instead of cart.currency.iso_code (breaks Shopify Markets).",
                remediation='Replace shop.currency with {{ cart.currency.iso_code | json }} in JSON-LD.',
                tags=("gmc", "shopify-markets", "currency"),
            )
        )

    # 2. Unfinished template placeholders
    for tag in soup(["script", "style", "noscript", "svg"]):
        tag.decompose()
    visible_text = re.sub(r"\s+", " ", soup.get_text(" ", strip=True)).strip()
    for pat in PLACEHOLDER_PATTERNS:
        for match in pat.finditer(visible_text):
            findings.append(
                GateFinding(
                    rule_id="GMC_TEMPLATE_PLACEHOLDER",
                    severity="CRITICAL",
                    category="gmc_misrepresentation",
                    location=location,
                    line=_line_for_substring(content, match.group(0)),
                    message=f"Unfinished template placeholder '{match.group(0)}' triggers GMC Misrepresentation.",
                    remediation="Replace placeholder text with verified merchant contact/policy copy.",
                    tags=("gmc", "misrepresentation"),
                )
            )
            break

    # 3. DOM vs JSON-LD Price & Currency Mismatch
    blocks = _extract_json_ld_blocks(content)
    offers = _extract_schema_offers(blocks)
    if not offers:
        return findings

    shopify_curr_m = SHOPIFY_CURRENCY_RE.search(content or "")
    active_curr: str | None = None
    rate_val: float | None = None
    if shopify_curr_m:
        inner = shopify_curr_m.group(1)
        am = re.search(r"""["']?active["']?\s*:\s*["']([A-Za-z]{3})["']""", inner)
        rm = re.search(r"""["']?rate["']?\s*:\s*["']?([0-9]+(?:\.[0-9]+)?)["']?""", inner)
        if am:
            active_curr = am.group(1).upper()
        if rm:
            try:
                rate_val = float(rm.group(1))
            except ValueError:
                rate_val = None

    raw_soup = BeautifulSoup(content or "", "html.parser")
    main_root = raw_soup.select_one("main, #MainContent, [role='main'], .product") or raw_soup
    dom_price: str | None = None
    matched_text = ""
    for selector in (".price-item--sale", ".price-item--regular", "[data-product-price]", ".product__price", ".price__current", "[itemprop='price']"):
        for el in main_root.select(selector):
            if _is_hidden_or_compare_price_element(el):
                continue
            txt = el.get_text(" ", strip=True) or str(el.get("content") or "")
            cand = parse_locale_price(txt)
            if cand and float(cand) > 0:
                dom_price = cand
                matched_text = txt
                break
        if dom_price:
            break

    dom_curr = active_curr
    if not dom_curr:
        meta_curr = raw_soup.select_one('meta[property="og:price:currency"], meta[property="product:price:currency"], meta[itemprop="priceCurrency"]')
        if meta_curr and meta_curr.get("content"):
            dom_curr = str(meta_curr["content"]).strip().upper()
    if not dom_curr and matched_text:
        dom_curr = _infer_currency_from_text(matched_text)

    target_offer = offers[0]
    schema_curr = str(target_offer.get("priceCurrency") or "").strip().upper()
    schema_price = parse_locale_price(target_offer.get("price") or target_offer.get("lowPrice"))
    is_converted = bool(rate_val is not None and abs(rate_val - 1.0) > 1e-4)

    if (dom_curr and schema_curr and dom_curr != schema_curr) or (is_converted and active_curr and schema_curr and active_curr != schema_curr):
        findings.append(
            GateFinding(
                rule_id="GMC_CURRENCY_MISMATCH",
                severity="HIGH",
                category="gmc_misrepresentation",
                location=location,
                line=_line_for_substring(content, schema_curr or "priceCurrency"),
                message=f"DOM/Shopify active currency ({dom_curr or active_curr}) disagrees with JSON-LD priceCurrency ({schema_curr}).",
                remediation="Emit cart.currency.iso_code in JSON-LD priceCurrency and sync Shopify Markets currency.",
                tags=("gmc", "currency"),
            )
        )
    elif dom_price and schema_price and dom_price != schema_price:
        findings.append(
            GateFinding(
                rule_id="GMC_PRICE_MISMATCH",
                severity="CRITICAL",
                category="gmc_misrepresentation",
                location=location,
                line=_line_for_substring(content, str(target_offer.get("price") or schema_price)),
                message=f"Rendered DOM price ({dom_price}) disagrees with JSON-LD Offer price ({schema_price}).",
                remediation="Bind JSON-LD price to selected_or_first_available_variant.price.",
                tags=("gmc", "price"),
            )
        )

    return findings


# ---------------------------------------------------------------------------
# 4. SSRF-Safe Staging URL Fetcher (Zero unpinned redirects/internal IPs)
# ---------------------------------------------------------------------------


def is_safe_public_url(url: str) -> bool:
    """Validate HTTP(S) public host on standard ports 80/443 with zero private/loopback IPs."""
    raw = (url or "").strip()
    if not raw:
        return False
    parts = urlsplit(raw)
    if parts.scheme not in {"http", "https"} or parts.username or parts.password:
        return False
    try:
        if parts.port not in (None, 80, 443):
            return False
    except ValueError:
        return False
    host = (parts.hostname or "").lower().rstrip(".")
    if not host or host in {"localhost", "localhost.localdomain"} or host.endswith((".localhost", ".local", ".internal")):
        return False
    try:
        ip_obj = ipaddress.ip_address(host)
        return ip_obj.is_global and not ip_obj.is_private and not ip_obj.is_loopback and not ip_obj.is_multicast
    except ValueError:
        return True


def default_safe_fetch(url: str, *, timeout: float = 10.0) -> tuple[int, str]:
    """Fetch a public staging URL safely after validating DNS resolution."""
    if not is_safe_public_url(url):
        return 0, ""
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        for rec in infos:
            ip_str = str(rec[4][0]).split("%", 1)[0]
            ip_obj = ipaddress.ip_address(ip_str)
            if not ip_obj.is_global or ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_multicast:
                return 0, ""
        resp = requests.get(url, timeout=timeout, allow_redirects=False)
        return int(resp.status_code), resp.text
    except Exception:
        return 0, ""


# ---------------------------------------------------------------------------
# 5. Repository / Staging Orchestration, Markdown Summary & SARIF Output
# ---------------------------------------------------------------------------


def _collect_repo_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    if not root.is_dir():
        return []
    files: list[Path] = []
    for candidate in sorted(root.rglob("*")):
        if not candidate.is_file():
            continue
        rel_parts = candidate.relative_to(root).parts
        if any(p in SKIP_DIRS for p in rel_parts):
            continue
        if candidate.suffix.lower() in SCAN_EXTENSIONS:
            files.append(candidate)
    return files


def scan_file_content(
    location: str,
    content: str,
    *,
    is_partial_snippet: bool = False,
    baseline_html: str | None = None,
) -> list[GateFinding]:
    """Run all ShopGuard CI checks against a single file or fetched HTML document."""
    findings: list[GateFinding] = []
    lower_loc = location.lower()

    if lower_loc.endswith((".css", ".scss")):
        if _css_has_unreplaced_focus_suppression(content):
            findings.append(
                GateFinding(
                    rule_id="WCAG_FOCUS_OUTLINE_SUPPRESSED",
                    severity="CRITICAL",
                    category="wcag",
                    location=location,
                    line=_line_for_substring(content, "outline"),
                    message="CSS suppresses :focus outline without visible :focus-visible indicator (WCAG 2.4.7).",
                    remediation="Add :focus-visible { outline: 2px solid currentColor; outline-offset: 2px; }.",
                    tags=("wcag", "css"),
                )
            )
        return findings

    findings.extend(scan_scripttags_in_content(location, content))
    findings.extend(scan_lemonsqueezy_sunset(location, content))

    if lower_loc.endswith((".html", ".htm", ".liquid")) or lower_loc.startswith(("http://", "https://")):
        wcag_findings, _ = audit_wcag_document(
            location, content, is_partial_snippet=is_partial_snippet
        )
        findings.extend(wcag_findings)
        if baseline_html is not None:
            findings.extend(
                check_wcag_regression(
                    location,
                    baseline_html,
                    content,
                    is_partial_snippet=is_partial_snippet,
                )
            )
        findings.extend(audit_gmc_content(location, content))

    return findings


def render_step_summary(
    *,
    findings: Sequence[GateFinding],
    license_decision: LicenseDecision,
    files_scanned: int,
    urls_scanned: int,
    verdict: str,
) -> str:
    """Render GitHub Actions $GITHUB_STEP_SUMMARY Markdown table."""
    counts = Counter(f.normalized_severity for f in findings)
    cat_counts = Counter(f.category for f in findings)
    lines = [
        "## ShopGuard Storefront CI Gate",
        "",
        f"- **Verdict:** `{verdict}`",
        f"- **License Tier:** `{license_decision.tier}` (`{license_decision.mode}` — `{license_decision.reason}`)",
        f"- **Scanned:** `{files_scanned}` repo file(s), `{urls_scanned}` staging URL(s)",
        "",
        "| Category | Findings |",
        "| :--- | ---: |",
        f"| Shopify `ScriptTag` Sunset (2027-03-01) | {cat_counts.get('shopify_scripttag_sunset', 0)} |",
        f"| LemonSqueezy Checkout Sunset (2027-03-31) | {cat_counts.get('checkout_sunset', 0)} |",
        f"| WCAG 2.1 AA & Regressions | {cat_counts.get('wcag', 0) + cat_counts.get('wcag_regression', 0)} |",
        f"| GMC Price/Currency & Misrepresentation | {cat_counts.get('gmc_misrepresentation', 0)} |",
        f"| **Total (Critical / High / Medium)** | **{len(findings)} ({counts.get('CRITICAL', 0)} / {counts.get('HIGH', 0)} / {counts.get('MEDIUM', 0)})** |",
        "",
    ]

    if not license_decision.allowed:
        lines.extend(
            [
                "> **Multi-Store / Matrix Upgrade Required:** Free tier covers 1 repo/store. "
                f"Add a Polar.sh Team/Org or offline Ed25519 key in `secrets.POLAR_LICENSE_KEY` ([Upgrade via Polar.sh]({POLAR_CHECKOUT_URL})).",
                "",
            ]
        )
    elif findings:
        lines.extend(
            [
                "| Severity | Rule ID | Location | Line | Details & Migration |",
                "| :--- | :--- | :--- | ---: | :--- |",
            ]
        )
        for item in findings[:50]:
            msg = item.message.replace("|", "\\|").replace("\n", " ")
            rem = item.remediation.replace("|", "\\|").replace("\n", " ")
            loc = item.location.replace("|", "\\|")
            lines.append(
                f"| `{item.normalized_severity}` | `{item.rule_id}` | `{loc}` | {item.line} | {msg} {rem} |"
            )
        if len(findings) > 50:
            lines.append(f"| ... | ... | ... | ... | *{len(findings) - 50} more findings in SARIF output* |")
        lines.append("")
    else:
        lines.append("All Storefront ScriptTag, LemonSqueezy, WCAG, and GMC gates passed cleanly.\n")

    return "\n".join(lines)


@dataclass
class CiGateRunResult:
    """Structured result returned by run_shopguard_ci for CLI and test assertions."""

    exit_code: int
    verdict: str
    findings: list[GateFinding] = field(default_factory=list)
    license_decision: LicenseDecision | None = None
    sarif_doc: dict[str, Any] = field(default_factory=dict)
    summary_markdown: str = ""
    files_scanned: int = 0
    urls_scanned: int = 0


def run_shopguard_ci(
    *,
    repo_path: str | Path = ".",
    staging_urls: Sequence[str] = (),
    store_targets: Sequence[str] = (),
    baseline_path: str | Path | None = None,
    sarif_file: str | Path = "shopguard-results.sarif",
    fail_on: str = "high",
    matrix_mode: bool = False,
    license_key: str = "",
    organization_id: str = POLAR_ORGANIZATION_ID,
    public_key: str | None = None,
    fetch_fn: Callable[[str], tuple[int, str]] | None = None,
    post_fn: Any = None,
    summary_path: str | Path | None = None,
    github_output_path: str | Path | None = None,
) -> CiGateRunResult:
    """Execute the full ShopGuard Storefront CI Gate and emit SARIF + Step Summary."""
    all_targets = [t.strip() for t in store_targets if t.strip()]
    if not all_targets:
        all_targets = [u.strip() for u in staging_urls if u.strip()]
    target_count = max(1, len(all_targets), 2 if matrix_mode else 1)

    decision = evaluate_license_gate(
        product="shopguard-ci",
        target_count=target_count,
        org_mode=False,
        license_key=license_key,
        organization_id=organization_id,
        public_key=public_key,
        post_fn=post_fn,
    )

    if not decision.allowed:
        gated_finding = GateFinding(
            rule_id="SHOPGUARD_LICENSE_REQUIRED",
            severity="HIGH",
            category="licensing",
            location="action.yml",
            line=1,
            message=f"Multi-store matrix ({target_count} targets) requires a Polar.sh Team/Org or Ed25519 license ({decision.reason}).",
            remediation=f"Provide polar-license-key input ({POLAR_CHECKOUT_URL}) or reduce store-targets to 1 for the free single-repo tier.",
            tags=("licensing", "polar"),
        )
        sarif_doc = build_sarif_log(
            tool_name=TOOL_NAME,
            tool_version=TOOL_VERSION,
            information_uri=TOOL_URI,
            findings=[gated_finding],
        )
        write_sarif_file(sarif_doc, sarif_file)
        md = render_step_summary(
            findings=[gated_finding],
            license_decision=decision,
            files_scanned=0,
            urls_scanned=0,
            verdict="GATED_LICENSE_REQUIRED",
        )
        write_step_summary(md, summary_path=summary_path)
        write_github_outputs(
            {
                "sarif-file": str(sarif_file),
                "findings-count": "1",
                "critical-count": "0",
                "license-tier": decision.tier,
                "verdict": "GATED_LICENSE_REQUIRED",
            },
            output_path=github_output_path,
        )
        return CiGateRunResult(
            exit_code=2,
            verdict="GATED_LICENSE_REQUIRED",
            findings=[gated_finding],
            license_decision=decision,
            sarif_doc=sarif_doc,
            summary_markdown=md,
        )

    root = Path(repo_path)
    base_root = Path(baseline_path) if baseline_path else None
    findings: list[GateFinding] = []
    files = _collect_repo_files(root)

    for file_path in files:
        rel = file_path.relative_to(root).as_posix() if root.is_dir() else file_path.name
        text = file_path.read_text(encoding="utf-8", errors="replace")
        is_partial = (
            file_path.suffix.lower() == ".liquid"
            and not rel.lower().startswith("layout/")
            and "<html" not in text.lower()
        )
        baseline_html: str | None = None
        if base_root is not None:
            cand_base = base_root / rel if base_root.is_dir() else base_root
            if cand_base.is_file():
                baseline_html = cand_base.read_text(encoding="utf-8", errors="replace")
        findings.extend(
            scan_file_content(
                rel,
                text,
                is_partial_snippet=is_partial,
                baseline_html=baseline_html,
            )
        )

    active_fetch = fetch_fn or default_safe_fetch
    urls_scanned = 0
    for url in [u.strip() for u in staging_urls if u.strip()]:
        status, html_text = active_fetch(url)
        urls_scanned += 1
        if status == 200 and html_text:
            findings.extend(scan_file_content(url, html_text, is_partial_snippet=False))
        else:
            findings.append(
                GateFinding(
                    rule_id="STAGING_URL_UNREACHABLE",
                    severity="MEDIUM",
                    category="staging_fetch",
                    location=url,
                    line=1,
                    message=f"Staging URL returned status={status} or failed SSRF public-IP validation.",
                    remediation="Ensure staging URL is publicly reachable over HTTP(S) ports 80/443.",
                    tags=("staging",),
                )
            )

    failed = should_fail_gate(findings, fail_on)
    verdict = "FAIL" if failed else "PASS"
    sarif_doc = build_sarif_log(
        tool_name=TOOL_NAME,
        tool_version=TOOL_VERSION,
        information_uri=TOOL_URI,
        findings=findings,
    )
    write_sarif_file(sarif_doc, sarif_file)
    md = render_step_summary(
        findings=findings,
        license_decision=decision,
        files_scanned=len(files),
        urls_scanned=urls_scanned,
        verdict=verdict,
    )
    write_step_summary(md, summary_path=summary_path)
    crit_count = sum(1 for f in findings if f.normalized_severity == "CRITICAL")
    write_github_outputs(
        {
            "sarif-file": str(sarif_file),
            "findings-count": str(len(findings)),
            "critical-count": str(crit_count),
            "license-tier": decision.tier,
            "verdict": verdict,
        },
        output_path=github_output_path,
    )
    return CiGateRunResult(
        exit_code=1 if failed else 0,
        verdict=verdict,
        findings=findings,
        license_decision=decision,
        sarif_doc=sarif_doc,
        summary_markdown=md,
        files_scanned=len(files),
        urls_scanned=urls_scanned,
    )


def _split_csv_or_lines(raw: str) -> list[str]:
    if not raw.strip():
        return []
    return [item.strip() for item in re.split(r"[\n,]+", raw) if item.strip()]


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint compatible with GitHub Actions INPUT_* environment variables."""
    parser = argparse.ArgumentParser(description="Run ShopGuard Storefront CI Gate.")
    parser.add_argument("--path", default=os.environ.get("INPUT_PATH", "."))
    parser.add_argument("--staging-urls", default=os.environ.get("INPUT_STAGING_URLS", ""))
    parser.add_argument("--store-targets", default=os.environ.get("INPUT_STORE_TARGETS", ""))
    parser.add_argument("--baseline-path", default=os.environ.get("INPUT_BASELINE_PATH", ""))
    parser.add_argument("--sarif-file", default=os.environ.get("INPUT_SARIF_FILE", "shopguard-results.sarif"))
    parser.add_argument("--fail-on", default=os.environ.get("INPUT_FAIL_ON", "high"))
    parser.add_argument("--matrix-mode", action="store_true", default=os.environ.get("INPUT_MATRIX_MODE", "").lower() == "true")
    parser.add_argument("--polar-license-key", default=os.environ.get("INPUT_POLAR_LICENSE_KEY", ""))
    parser.add_argument("--polar-org-id", default=os.environ.get("INPUT_POLAR_ORG_ID") or POLAR_ORGANIZATION_ID)
    parser.add_argument("--ed25519-public-key", default=os.environ.get("INPUT_ED25519_PUBLIC_KEY", ""))
    args = parser.parse_args(argv)

    result = run_shopguard_ci(
        repo_path=args.path,
        staging_urls=_split_csv_or_lines(args.staging_urls),
        store_targets=_split_csv_or_lines(args.store_targets),
        baseline_path=args.baseline_path or None,
        sarif_file=args.sarif_file,
        fail_on=args.fail_on,
        matrix_mode=args.matrix_mode,
        license_key=args.polar_license_key,
        organization_id=args.polar_org_id,
        public_key=args.ed25519_public_key or None,
    )
    print(f"ShopGuard CI Gate: {result.verdict} ({len(result.findings)} finding(s))")
    return result.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
