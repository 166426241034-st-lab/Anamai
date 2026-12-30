"""DOH Data Quality Monitoring System — Phase 1 (Full-Site Concurrent Scan & Watchdog UI)."""

import argparse
import html
import io
import json
import os
import re
import smtplib
import socket
import ssl
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlparse

import requests
import yaml
from bs4 import BeautifulSoup
from requests.adapters import HTTPAdapter

try:
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    pass

try:
    from pypdf import PdfReader
    HAS_PYPDF = True
except ImportError:
    HAS_PYPDF = False

TH_TZ = timezone(timedelta(hours=7))
THAI_MONTHS = [
    "", "ม.ค.", "ก.พ.", "มี.ค.", "เม.ย.", "พ.ค.", "มิ.ย.",
    "ก.ค.", "ส.ค.", "ก.ย.", "ต.ค.", "พ.ย.", "ธ.ค.",
]
SEVERITY_ORDER = {"CRITICAL": 0, "WARNING": 1, "INFO": 2}
CATEGORY_ORDER = {"SECURITY": 0, "PAGE": 1, "FILE": 2, "PERF_SSL": 3}

DOC_EXTENSIONS = (
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".zip", ".rar", ".csv"
)
MEDIA_SKIP_EXTS = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
    ".mp4", ".mp3", ".avi", ".mov", ".woff", ".woff2", ".ttf", ".eot", ".css", ".js", ".xml",
)
TRACKING_QUERY_KEYS = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "mc_cid", "mc_eid",
}
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly", "s.id", "qr.ae",
}

CATEGORY_META = {
    "PAGE": ("เนื้อหา/หน้าเว็บ", "#0369a1", "#f0f9ff"),
    "FILE": ("เอกสาร/ไฟล์แนบ", "#7c3aed", "#f5f3ff"),
    "PERF_SSL": ("ความเร็วเว็บ / SSL", "#b45309", "#fffbeb"),
    "SECURITY": ("ความมั่นคงปลอดภัย", "#be123c", "#fff1f2"),
}


def now_th() -> datetime:
    return datetime.now(TH_TZ)


def format_thai_dt(dt: datetime) -> Tuple[str, str]:
    date_th = f"{dt.day} {THAI_MONTHS[dt.month]} {dt.year + 543}"
    time_th = dt.strftime("%H:%M น.")
    return date_th, time_th


def bare_domain(hostname: str) -> str:
    h = (hostname or "").lower().strip()
    return h[4:] if h.startswith("www.") else h


def host_variants(hostname: str) -> Set[str]:
    h = (hostname or "").lower().strip()
    if not h:
        return set()
    bare = bare_domain(h)
    return {bare, f"www.{bare}"}


def is_same_org_host(host: str, base_hostname: str) -> bool:
    h = (host or "").lower().strip()
    b = bare_domain(base_hostname)
    if not h or not b:
        return False
    return h == b or h.endswith("." + b)


def is_domain_in_set(host: str, domain_set: Set[str]) -> bool:
    h = bare_domain(host)
    if not h:
        return False
    for d in domain_set:
        d_clean = bare_domain(d)
        if h == d_clean or h.endswith("." + d_clean):
            return True
    return False


def normalize_url(url: str) -> str:
    clean = (url or "").split("#")[0].strip()
    try:
        p = urlparse(clean)
    except ValueError:
        return clean
    if p.scheme in ("http", "https") and p.hostname:
        path = p.path.rstrip("/") if len(p.path) > 1 else p.path
        if p.query:
            filtered_qs = [
                (k, v) for k, v in parse_qsl(p.query, keep_blank_values=True)
                if k.lower() not in TRACKING_QUERY_KEYS
            ]
            query = urlencode(filtered_qs, doseq=True)
        else:
            query = ""
        return p._replace(netloc=p.netloc.lower(), path=path, query=query).geturl()
    return clean


def compile_regex_list(patterns: List[str]) -> List[re.Pattern]:
    compiled: List[re.Pattern] = []
    for pat in patterns or []:
        if not pat:
            continue
        try:
            compiled.append(re.compile(pat, re.I))
        except re.error as exc:
            print(f"[WARN] ข้าม Regex ที่รูปแบบไม่ถูกต้อง '{pat}': {exc}", flush=True)
    return compiled


def is_ignored_url(
    url: str,
    ignored_urls: Set[str],
    ignored_url_rxs: List[re.Pattern],
) -> bool:
    norm = normalize_url(url)
    if norm in ignored_urls:
        return True
    unquoted = unquote(norm)
    return any(rx.search(norm) or rx.search(unquoted) for rx in ignored_url_rxs)


def strip_code_hashes(raw_html: str) -> str:
    """ตัดค่า hash/token แบบสุ่มใน integrity, nonce, base64 ออกเพื่อกันแจ้งเตือนหลอกในโค้ด"""
    cleaned = re.sub(
        r"""\b(?:integrity|nonce|data-hash|srcset)\s*=\s*(?:"[^"]*"|'[^']*')""",
        " ",
        raw_html,
        flags=re.I,
    )
    cleaned = re.sub(r"data:[a-z0-9.+-]+/[a-z0-9.+-]+;base64,[a-z0-9+/=]+", " ", cleaned, flags=re.I)
    return cleaned


def finding_sort_key(f: "Finding") -> Tuple[int, int, int, str]:
    sec_priority = 0 if f.category == "SECURITY" else 1
    return (
        sec_priority,
        SEVERITY_ORDER.get(f.severity, 9),
        CATEGORY_ORDER.get(f.category, 9),
        f.site_id,
    )


def extract_snippet(text: str, keyword: str, radius: int = 55) -> str:
    if not text or not keyword:
        return ""
    idx = text.lower().find(keyword.lower())
    if idx < 0:
        return ""
    start = max(0, idx - radius)
    end = min(len(text), idx + len(keyword) + radius)
    snippet = re.sub(r"\s+", " ", text[start:end]).strip()
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(text) else ""
    return f"{prefix}{snippet}{suffix}"


def describe_anchor(a_tag) -> str:
    text = re.sub(r"\s+", " ", a_tag.get_text(" ", strip=True))
    if not text:
        img = a_tag.find("img")
        if img and (img.get("alt") or img.get("title")):
            text = f"[รูปภาพ: {(img.get('alt') or img.get('title')).strip()}]"
        elif a_tag.get("title"):
            text = f"[title: {a_tag.get('title').strip()}]"
        elif a_tag.get("aria-label"):
            text = f"[aria-label: {a_tag.get('aria-label').strip()}]"
        else:
            text = "(ไม่มีข้อความบนลิงก์)"
    return text[:100]


def describe_tag_location(tag) -> str:
    parts = [f"<{tag.name}>"]
    if tag.get("id"):
        parts.append(f'id="{tag.get("id")}"')
    classes = tag.get("class") or []
    if classes:
        parts.append(f'class="{" ".join(classes[:3])}"')
    style = (tag.get("style") or "").strip()
    if style:
        parts.append(f'style="{style[:60]}"')
    return " ".join(parts)


def detect_client_redirect(soup: BeautifulSoup, link_base: str) -> Tuple[str, str]:
    """ตรวจจับ <meta http-equiv='refresh'> และ JavaScript redirect เบื้องต้น"""
    meta_url = ""
    for meta in soup.find_all("meta"):
        http_equiv = (meta.get("http-equiv") or "").lower().strip()
        if http_equiv == "refresh":
            content = meta.get("content") or ""
            m = re.search(r"url\s*=\s*['\"]?([^'\";\s>]+)", content, re.I)
            if m:
                cand = normalize_url(urljoin(link_base, m.group(1).strip()))
                try:
                    if urlparse(cand).scheme in ("http", "https"):
                        meta_url = cand
                        break
                except ValueError:
                    pass

    js_url = ""
    rx_js = re.compile(
        r"""(?:window\.)?(?:top\.)?location(?:\.href)?\s*=\s*['"]([^'"]+)['"]"""
        r"""|(?:window\.)?location\.(?:replace|assign)\(\s*['"]([^'"]+)['"]\s*\)""",
        re.I,
    )
    for sc in soup.find_all("script"):
        txt = sc.string or sc.get_text() or ""
        if not txt or len(txt) > 50000:
            continue
        m = rx_js.search(txt)
        if m:
            raw_target = (m.group(1) or m.group(2) or "").strip()
            if not raw_target or raw_target.startswith(("#", "javascript:")):
                continue
            cand = normalize_url(urljoin(link_base, raw_target))
            try:
                p = urlparse(cand)
                if p.scheme in ("http", "https") and p.hostname:
                    js_url = cand
                    break
            except ValueError:
                pass
    return meta_url, js_url


@dataclass
class Finding:
    site_id: str
    site_name: str
    category: str          # PAGE | FILE | PERF_SSL | SECURITY
    issue_type: str
    severity: str          # CRITICAL | WARNING | INFO
    title: str
    explanation: str
    location_detail: str
    root_cause: str
    page_url: str
    target_url: str = ""
    action_tip: str = ""
    owner: str = "IT_INFRA"

    @property
    def dedup_key(self) -> str:
        return f"{self.site_id}|{self.category}|{self.issue_type}|{self.severity}|{self.title}|{self.target_url or self.page_url}"


@dataclass
class SiteResult:
    site_id: str
    site_name: str
    base_url: str
    status: str = "PASS"   # PASS | WARNING | CRITICAL | SCAN_FAILED
    pages_scanned: int = 0
    pages_ok: int = 0
    files_checked: int = 0
    files_ok: int = 0
    skipped_demo_items: int = 0
    ssl_checked: int = 0
    ssl_days_left: Optional[int] = None
    ssl_chain_incomplete: bool = False
    avg_response_sec: Optional[float] = None
    scan_duration_sec: float = 0.0
    stopped_by_time_limit: bool = False
    findings: List[Finding] = field(default_factory=list)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "CRITICAL")

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "WARNING")


def load_configs(config_dir: Path) -> Dict[str, Any]:
    def _read_yaml(name: str) -> Dict[str, Any]:
        p = config_dir / name
        with p.open("r", encoding="utf-8") as fh:
            return yaml.safe_load(fh) or {}

    return {
        "sites": _read_yaml("sites.yaml"),
        "security": _read_yaml("security_rules.yaml"),
        "whitelist": _read_yaml("whitelist.yaml"),
    }


def is_maintenance_active(whitelist: Dict[str, Any]) -> Tuple[bool, str]:
    mm = whitelist.get("maintenance_mode") or {}
    if not mm.get("enabled"):
        return False, ""
    until_str = (mm.get("until") or "").strip()
    if until_str:
        try:
            until_dt = datetime.strptime(until_str, "%Y-%m-%d %H:%M").replace(tzinfo=TH_TZ)
            if now_th() > until_dt:
                return False, ""
        except ValueError:
            pass
    return True, mm.get("reason") or "อยู่ระหว่างปิดปรับปรุงระบบตามกำหนด"


def create_session(user_agent: str, max_workers: int = 5, verify_ssl: bool = True) -> requests.Session:
    session = requests.Session()
    session.verify = verify_ssl
    pool_size = max(16, max_workers * 3)
    adapter = HTTPAdapter(pool_connections=pool_size, pool_maxsize=pool_size)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.headers.update({
        "User-Agent": user_agent,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "th-TH,th;q=0.9,en-US;q=0.8,en;q=0.7",
    })
    return session


def request_with_retry(
    session: requests.Session,
    url: str,
    timeout: int,
    max_retries: int,
    backoff: float,
    headers: Optional[Dict[str, str]] = None,
    stream: bool = False,
) -> Tuple[Optional[requests.Response], float, str]:
    retry_statuses = {429, 500, 502, 503, 504}
    last_err = ""
    verify_override: Optional[bool] = None
    for attempt in range(max_retries):
        t0 = time.monotonic()
        try:
            kwargs: Dict[str, Any] = {
                "headers": headers,
                "timeout": timeout,
                "allow_redirects": True,
                "stream": stream,
            }
            if verify_override is not None:
                kwargs["verify"] = verify_override
            resp = session.get(url, **kwargs)
            elapsed = time.monotonic() - t0
            if resp.status_code in retry_statuses and attempt < max_retries - 1:
                resp.close()
                time.sleep(backoff * (attempt + 1))
                continue
            return resp, elapsed, ""
        except requests.exceptions.SSLError as exc:
            last_err = f"{type(exc).__name__}: {exc}"
            host = (urlparse(url).hostname or "").lower()
            # หากโดเมนย่อยหน่วยงาน (.moph.go.th) มี SSL chain ไม่ครบ ให้ลองเชื่อมต่อแบบผ่อนผันในรอบถัดไป
            if verify_override is None and host.endswith(".moph.go.th"):
                verify_override = False
                continue
            if attempt < max_retries - 1:
                time.sleep(backoff * (attempt + 1))
        except Exception as exc:
            last_err = f"{type(exc).__name__}: {exc}"
            if attempt < max_retries - 1:
                time.sleep(backoff * (attempt + 1))
    return None, 0.0, last_err


def inspect_ssl(url: str) -> Tuple[Optional[int], bool, str]:
    """ตรวจ SSL พร้อมคืนค่า (จำนวนวันก่อนหมดอายุ, verify_ok, ข้อความ error)"""
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return None, True, ""
    host = parsed.hostname
    port = parsed.port or 443
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                exp_dt = datetime.strptime(
                    cert["notAfter"], "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)
                return (exp_dt - datetime.now(timezone.utc)).days, True, ""
    except ssl.SSLError as exc:
        # กรณี SSL Chain ไม่สมบูรณ์ ให้ดึงใบรับรองแบบไม่ตรวจ Chain (ส่ง SNI ด้วย) แล้วอ่านวันหมดอายุผ่าน openssl
        days_left = None
        try:
            unverified_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            unverified_ctx.check_hostname = False
            unverified_ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=8) as sock:
                with unverified_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    der = ssock.getpeercert(binary_form=True)
                    if der:
                        pem = ssl.DER_cert_to_PEM_cert(der)
                        proc = subprocess.run(
                            ["openssl", "x509", "-noout", "-enddate"],
                            input=pem, text=True, capture_output=True, timeout=5,
                        )
                        if proc.returncode == 0 and "notAfter=" in proc.stdout:
                            raw_date = proc.stdout.strip().split("notAfter=", 1)[1].strip()
                            exp_dt = datetime.strptime(
                                raw_date, "%b %d %H:%M:%S %Y %Z"
                            ).replace(tzinfo=timezone.utc)
                            days_left = (exp_dt - datetime.now(timezone.utc)).days
        except Exception:
            pass
        return days_left, False, str(exc)
    except Exception as exc:
        return None, True, str(exc)


def resolve_short_url(
    session: requests.Session,
    url: str,
    cache: Dict[str, Tuple[str, int, str]],
    lock: threading.Lock,
    timeout: int = 12,
) -> Tuple[str, int, str]:
    with lock:
        if url in cache:
            return cache[url]
    final_url, status, err = url, 0, ""
    try:
        resp = session.get(url, timeout=min(timeout, 12), allow_redirects=True, stream=True)
        try:
            final_url = resp.url or url
            status = resp.status_code
        finally:
            resp.close()
    except Exception as exc:
        err = f"{type(exc).__name__}: {exc}"
    with lock:
        cache[url] = (final_url, status, err)
    return final_url, status, err


def strip_allowed_phrases(text: str, allowed_phrases: List[str]) -> str:
    cleaned = text
    for phrase in allowed_phrases:
        if phrase:
            cleaned = cleaned.replace(phrase, " ")
    return cleaned


def find_hidden_reason(tag, hidden_css_regexes: List[re.Pattern]) -> str:
    for node in [tag] + list(tag.parents):
        name = getattr(node, "name", "") or ""
        if name in ("[document]", "html", "body"):
            continue
        if name in ("head", "script", "style", "noscript", "template", "meta"):
            return f"ซ่อนอยู่ในแท็ก <{name}>"
        if node.has_attr("hidden"):
            return f"ซ่อนด้วยแอตทริบิวต์ hidden บน {describe_tag_location(node)}"
        if (node.get("aria-hidden") or "").lower() == "true":
            return f'ซ่อนด้วย aria-hidden="true" บน {describe_tag_location(node)}'
        style = node.get("style") or ""
        for rx in hidden_css_regexes:
            if rx.search(style):
                return f"ซ่อนด้วย CSS ({rx.pattern}) บน {describe_tag_location(node)}"
        classes = [c.lower() for c in (node.get("class") or [])]
        for c in ("d-none", "hidden", "sr-only", "visually-hidden"):
            if c in classes:
                return f'ซ่อนด้วย class="{c}" บน {describe_tag_location(node)}'
    return ""


def match_keyword(text_lower: str, kw: str) -> bool:
    k = kw.lower().strip()
    if not k:
        return False
    if re.fullmatch(r"[a-z0-9 ._-]+", k):
        return bool(re.search(rf"(?<![a-z0-9]){re.escape(k)}(?![a-z0-9])", text_lower))
    return k in text_lower


def locate_hidden_keyword(soup: BeautifulSoup, kw: str, allowed_phrases: List[str]) -> Tuple[str, str]:
    for tag_name in ("script", "meta", "noscript", "template", "style", "a", "div", "span", "p"):
        for tag in soup.find_all(tag_name):
            raw_tag = strip_allowed_phrases(strip_code_hashes(str(tag)), allowed_phrases)
            if match_keyword(raw_tag.lower(), kw):
                snippet = extract_snippet(raw_tag, kw, radius=45)
                return f"ซ่อนในโค้ดหลังบ้าน {describe_tag_location(tag)}", snippet
    raw_all = strip_allowed_phrases(strip_code_hashes(str(soup)), allowed_phrases)
    return "ซ่อนในซอร์สโค้ด HTML หลังบ้าน (ไม่แสดงผลหน้าเว็บปกติ)", extract_snippet(raw_all, kw, radius=45)


def check_security_on_page(
    session: requests.Session,
    site: Dict[str, Any],
    page_url: str,
    soup: BeautifulSoup,
    sec_rules: Dict[str, Any],
    whitelist: Dict[str, Any],
    short_link_cache: Dict[str, Tuple[str, int, str]],
    short_link_lock: threading.Lock,
    timeout: int,
) -> List[Finding]:
    findings: List[Finding] = []
    owner = site.get("owner_default", "IT_INFRA")
    allowed_phrases = whitelist.get("allowed_context_phrases") or []
    ignored_ext_domains = {d.lower() for d in (whitelist.get("ignored_domains_for_external_check") or [])}
    hidden_regexes = compile_regex_list(sec_rules.get("hidden_css_patterns") or [])
    suspicious_domain_rxs = compile_regex_list(sec_rules.get("suspicious_domains_regex") or [])
    dangerous_exts = tuple((sec_rules.get("dangerous_file_extensions") or []))
    gambling_kws = sec_rules.get("gambling_keywords") or []

    keyword_groups = [
        ("คำต้องห้ามเว็บพนัน", gambling_kws),
        ("คำต้องห้ามลามก/อนาจาร", sec_rules.get("nsfw_keywords") or []),
        ("คำต้องห้ามสแปม/หลอกลวง", sec_rules.get("spam_keywords") or []),
    ]

    visible_soup = BeautifulSoup(str(soup), "html.parser")
    for t in visible_soup.find_all(["script", "style", "noscript", "template"]):
        t.decompose()
    visible_text = strip_allowed_phrases(visible_soup.get_text(" ", strip=True), allowed_phrases)
    visible_lower = visible_text.lower()
    raw_html_clean = strip_allowed_phrases(strip_code_hashes(str(soup)), allowed_phrases)
    raw_lower = raw_html_clean.lower()

    for label, kw_list in keyword_groups:
        vis_hits = [kw for kw in kw_list if match_keyword(visible_lower, kw)]
        if vis_hits:
            sample_snippet = extract_snippet(visible_text, vis_hits[0], radius=55)
            findings.append(Finding(
                site_id=site["id"], site_name=site["name"],
                category="SECURITY", issue_type=f"พบ{label} (หน้าเว็บ)",
                severity="CRITICAL",
                title=f"พบ{label}แสดงบนหน้าเว็บ ({', '.join(vis_hits[:4])})",
                explanation="ตรวจพบคำที่ไม่เหมาะสมหรือเข้าข่ายถูกแทรกเนื้อหาแสดงให้ผู้ใช้งานทั่วไปมองเห็นโดยตรงบนหน้าเว็บ",
                location_detail=f'ข้อความที่พบบนหน้าเว็บ: "{sample_snippet}"',
                root_cause=f"ตรวจพบคำต้องห้ามตรงตามกฎความปลอดภัยจำนวน {len(vis_hits)} คำ: {', '.join(vis_hits[:8])}",
                page_url=page_url, owner=owner,
                action_tip="1) เปิดลิงก์ 'พบที่หน้า' แล้วกด Ctrl+F ค้นหาคำที่ระบุ 2) หากเป็นการถูกแทรกเนื้อหาให้ลบออกทันที 3) เปลี่ยนรหัสผ่านผู้ดูแลระบบและตรวจสอบไฟล์ที่ถูกแก้ไขล่าสุด",
            ))
        else:
            raw_hits = [kw for kw in kw_list if match_keyword(raw_lower, kw)]
            if raw_hits:
                loc_tag, snippet = locate_hidden_keyword(soup, raw_hits[0], allowed_phrases)
                findings.append(Finding(
                    site_id=site["id"], site_name=site["name"],
                    category="SECURITY", issue_type=f"พบ{label} (ซ่อนในโค้ด)",
                    severity="WARNING",
                    title=f"พบ{label}ซ่อนในโค้ดหลังบ้าน ({', '.join(raw_hits[:4])})",
                    explanation="ไม่แสดงบนหน้าเว็บปกติ แต่พบคำต้องห้ามฝังอยู่ในโค้ด HTML/Script หลังบ้าน ซึ่งอาจเป็นโค้ดแฝง (SEO Spam) หรือข้อมูลตกค้าง",
                    location_detail=f'{loc_tag} | บริบทในโค้ด: "{snippet}"',
                    root_cause=f"พบคำต้องห้ามใน Source Code หลังบ้าน: {', '.join(raw_hits[:8])} (ไม่พบในเนื้อหาที่แสดงหน้าบ้าน)",
                    page_url=page_url, owner=owner,
                    action_tip=f"1) เปิดหน้าเว็บแล้วกด Ctrl+U เพื่อดู Source Code 2) กด Ctrl+F ค้นหาคำว่า '{raw_hits[0]}' 3) หากเป็นโค้ดแฝงให้แจ้งฝ่าย IT ลบและตรวจสอบช่องโหว่ (หากเป็นคำปกติในระบบให้เพิ่มลง config/whitelist.yaml)",
                ))

    for pat in (sec_rules.get("technical_error_patterns") or []):
        m = re.search(pat, visible_text, re.I)
        if m:
            matched_txt = m.group(0)
            snippet = extract_snippet(visible_text, matched_txt, radius=60)
            findings.append(Finding(
                site_id=site["id"], site_name=site["name"],
                category="PAGE", issue_type="ข้อความ Error ระบบหลุดหน้าเว็บ",
                severity="WARNING",
                title=f"พบข้อความ Error ทางเทคนิคบนหน้าเว็บ ({matched_txt[:40]})",
                explanation="หน้าเว็บเปิดได้แต่แสดงข้อความผิดพลาดของโปรแกรมหรือฐานข้อมูลให้ประชาชนเห็น ซึ่งอาจทำให้ข้อมูลบางส่วนไม่แสดงผล",
                location_detail=f'ข้อความที่พบบนหน้าเว็บ: "{snippet}"',
                root_cause=f"ระบบแสดงข้อความผิดพลาดตรงกับแพตเทิร์น '{pat}' (ข้อความที่พบ: {matched_txt})",
                page_url=page_url, owner=owner,
                action_tip="1) เปิดหน้าเว็บดังกล่าวเพื่อดูตำแหน่งที่แสดง Error 2) แจ้งผู้ดูแลระบบตรวจสอบ Error Log และปิดการแสดง Debug Mode บนเซิร์ฟเวอร์จริง",
            ))
            break

    perm = sec_rules.get("permission_lock_patterns") or {}
    for body_kw in (perm.get("body_keywords") or []):
        if body_kw.lower() in visible_lower:
            snippet = extract_snippet(visible_text, body_kw, radius=55)
            findings.append(Finding(
                site_id=site["id"], site_name=site["name"],
                category="PAGE", issue_type="ติดหน้าขอสิทธิ์เข้าถึง",
                severity="WARNING",
                title="หน้าเว็บติดหน้าขอสิทธิ์เข้าถึง (Permission Lock)",
                explanation="ประชาชนทั่วไปไม่สามารถเปิดดูข้อมูลหน้านี้ได้โดยตรง เพราะระบบบังคับให้ล็อกอินหรือขอสิทธิ์เข้าถึงก่อน",
                location_detail=f'ข้อความที่พบบนหน้าเว็บ: "{snippet}"',
                root_cause=f"ตรวจพบข้อความแจ้งเตือนสิทธิ์เข้าถึง: '{body_kw}'",
                page_url=page_url, owner=owner,
                action_tip="1) ตรวจสอบการตั้งค่าการเผยแพร่หน้าเว็บหรือเอกสารที่ฝังอยู่ (Embed) 2) เปลี่ยนสิทธิ์เป็นสาธารณะ (ทุกคนที่มีลิงก์สามารถดูได้)",
            ))
            break

    base_host = (urlparse(site["base_url"]).hostname or "").lower()
    perm_hosts = {h.lower() for h in (perm.get("url_hosts") or [])}
    for a in soup.find_all("a", href=True):
        href = (a.get("href") or "").strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        try:
            full_href = normalize_url(urljoin(page_url, href))
            parsed = urlparse(full_href)
        except ValueError:
            continue
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            continue
        host = parsed.hostname.lower()
        path_lower = parsed.path.lower()
        anchor_text = describe_anchor(a)
        hidden_why = find_hidden_reason(a, hidden_regexes)

        if any(path_lower.endswith(ext) for ext in dangerous_exts):
            ext_found = Path(path_lower).suffix
            findings.append(Finding(
                site_id=site["id"], site_name=site["name"],
                category="SECURITY", issue_type="ลิงก์ไฟล์อันตราย",
                severity="CRITICAL",
                title=f"พบลิงก์ดาวน์โหลดไฟล์อันตราย ({ext_found})",
                explanation="พบลิงก์ชี้ไปยังไฟล์โปรแกรมติดตั้งหรือสคริปต์ปฏิบัติการ ซึ่งอาจเป็นมัลแวร์หรือไฟล์ที่ถูกผู้ไม่หวังดีนำมาวางไว้",
                location_detail=f'ข้อความบนปุ่ม/ลิงก์: "{anchor_text}" | แท็ก: {describe_tag_location(a)}' + (f" | {hidden_why}" if hidden_why else ""),
                root_cause=f"ลิงก์ปลายทางลงท้ายด้วยนามสกุลไฟล์ความเสี่ยงสูง ({ext_found})",
                page_url=page_url, target_url=full_href, owner=owner,
                action_tip="1) ตรวจสอบลิงก์ดังกล่าวในระบบหลังบ้าน 2) หากไม่ได้เผยแพร่โดยหน่วยงานให้ลบลิงก์และไฟล์ออกจากเซิร์ฟเวอร์ทันที",
            ))
            continue

        if is_same_org_host(host, base_host) or is_domain_in_set(host, ignored_ext_domains):
            continue

        # หากเป็นลิงก์ย่อ (เช่น bit.ly) ให้ตามไปดูปลายทางจริงก่อนตัดสินใจ (ลดแจ้งเตือนหลอกสำหรับลิงก์ราชการ)
        if bare_domain(host) in SHORTENER_DOMAINS:
            final_url, st_code, err_txt = resolve_short_url(
                session, full_href, short_link_cache, short_link_lock, timeout=timeout
            )
            if err_txt:
                continue
            final_parsed = urlparse(final_url)
            final_host = (final_parsed.hostname or "").lower()
            final_path = final_parsed.path.lower()

            if st_code >= 400 and final_host in SHORTENER_DOMAINS:
                findings.append(Finding(
                    site_id=site["id"], site_name=site["name"],
                    category="PAGE", issue_type=f"ลิงก์ย่อเสีย (HTTP {st_code})",
                    severity="WARNING",
                    title=f"ลิงก์ย่อ '{host}' เปิดไม่ได้ (HTTP {st_code})",
                    explanation="ลิงก์ย่อที่แปะไว้บนหน้าเว็บหมดอายุหรือเปิดปลายทางไม่ได้",
                    location_detail=f'ข้อความบนปุ่ม/ลิงก์: "{anchor_text}"',
                    root_cause=f"ลิงก์ย่อ {full_href} ตอบกลับ HTTP {st_code}",
                    page_url=page_url, target_url=full_href, owner=owner,
                    action_tip="แก้ไขลิงก์เป็น URL เต็มที่ใช้งานได้จริง หรือลบลิงก์ออกหากยกเลิกแล้ว",
                ))
                continue

            if any(final_path.endswith(ext) for ext in dangerous_exts):
                ext_found = Path(final_path).suffix
                findings.append(Finding(
                    site_id=site["id"], site_name=site["name"],
                    category="SECURITY", issue_type="ลิงก์ย่อชี้ไปไฟล์อันตราย",
                    severity="CRITICAL",
                    title=f"ลิงก์ย่อ '{host}' พาไปยังไฟล์อันตราย ({ext_found})",
                    explanation="ลิงก์ย่อถูกส่งต่อไปยังไฟล์โปรแกรมติดตั้งหรือสคริปต์ที่มีความเสี่ยงสูง",
                    location_detail=f'ข้อความบนปุ่ม/ลิงก์: "{anchor_text}" | ปลายทางจริง: {final_url}',
                    root_cause=f"ลิงก์ย่อ {full_href} ส่งต่อไปยังไฟล์ความเสี่ยงสูง ({ext_found})",
                    page_url=page_url, target_url=final_url, owner=owner,
                    action_tip="ตรวจสอบและลบลิงก์นี้ออกจากหน้าเว็บทันทีหากไม่ได้เผยแพร่โดยหน่วยงาน",
                ))
            elif (
                final_host
                and not is_same_org_host(final_host, base_host)
                and not is_domain_in_set(final_host, ignored_ext_domains)
                and bare_domain(final_host) not in SHORTENER_DOMAINS
            ):
                if any(rx.search(final_host) for rx in suspicious_domain_rxs) or any(
                    match_keyword(unquote(final_url).lower(), kw) for kw in gambling_kws
                ):
                    findings.append(Finding(
                        site_id=site["id"], site_name=site["name"],
                        category="SECURITY", issue_type="ลิงก์ย่อชี้ไปโดเมนต้องสงสัย",
                        severity="CRITICAL",
                        title=f"ลิงก์ย่อ '{host}' ส่งต่อไปยังโดเมนต้องสงสัย '{final_host}'",
                        explanation="ลิงก์ย่อบนหน้าเว็บพาผู้ใช้งานไปยังปลายทางที่มีความเสี่ยงหรือเข้าข่ายเว็บไม่พึงประสงค์",
                        location_detail=f'ข้อความบนปุ่ม/ลิงก์: "{anchor_text}" | ปลายทางจริง: {final_url}',
                        root_cause=f"ลิงก์ย่อ {full_href} ส่งต่อไปยัง '{final_host}' ซึ่งตรงกับกฎความปลอดภัย",
                        page_url=page_url, target_url=final_url, owner=owner,
                        action_tip="ลบลิงก์ออกจากหน้าเว็บทันทีและตรวจสอบผู้แก้ไขหน้าเว็บนี้",
                    ))
                elif final_host in perm_hosts:
                    findings.append(Finding(
                        site_id=site["id"], site_name=site["name"],
                        category="PAGE", issue_type="ลิงก์ย่อติดหน้าล็อกอิน",
                        severity="WARNING",
                        title=f"ลิงก์ย่อ '{host}' พาไปยังหน้าล็อกอิน ({final_host})",
                        explanation="ประชาชนคลิกลิงก์แล้วถูกดีดไปหน้าให้ล็อกอิน ไม่สามารถเข้าดูข้อมูลได้โดยตรง",
                        location_detail=f'ข้อความบนปุ่ม/ลิงก์: "{anchor_text}" | ปลายทางจริง: {final_url}',
                        root_cause=f"ลิงก์ย่อส่งต่อไปยังหน้าล็อกอินของ {final_host}",
                        page_url=page_url, target_url=full_href, owner=owner,
                        action_tip="เปิดสิทธิ์เอกสาร/แบบฟอร์มปลายทางเป็นสาธารณะ (ทุกคนที่มีลิงก์ดูได้)",
                    ))
            continue

        if any(rx.search(host) for rx in suspicious_domain_rxs):
            findings.append(Finding(
                site_id=site["id"], site_name=site["name"],
                category="SECURITY",
                issue_type="ลิงก์โดเมนต้องสงสัย (ซ่อนหลังบ้าน)" if hidden_why else "ลิงก์โดเมนต้องสงสัย",
                severity="WARNING" if hidden_why else "CRITICAL",
                title=f"พบลิงก์ชี้ไปโดเมนต้องสงสัย '{host}'" + (" (ซ่อนในโค้ด)" if hidden_why else ""),
                explanation="พบลิงก์ที่ชี้ไปยังโดเมนภายนอกความเสี่ยงสูง ซึ่งอาจเสี่ยงต่อการพาผู้ใช้ไปเว็บไม่พึงประสงค์",
                location_detail=f'ข้อความบนปุ่ม/ลิงก์: "{anchor_text}" | แท็ก: {describe_tag_location(a)}' + (f" | {hidden_why}" if hidden_why else ""),
                root_cause=f"โดเมนปลายทาง '{host}' ตรงกับกฎตรวจจับโดเมนความเสี่ยงสูง",
                page_url=page_url, target_url=full_href, owner=owner,
                action_tip="1) ตรวจสอบลิงก์ในหน้าต้นทาง (หากซ่อนให้กด Ctrl+U ค้นหาชื่อโดเมน) 2) หากไม่ใช่ลิงก์ที่หน่วยงานตั้งใจเผยแพร่ให้ลบทิ้งทันที",
            ))
        elif host in perm_hosts:
            findings.append(Finding(
                site_id=site["id"], site_name=site["name"],
                category="PAGE", issue_type="ลิงก์ติดหน้าล็อกอินภายนอก",
                severity="WARNING",
                title=f"พบลิงก์ชี้ไปยังหน้าล็อกอิน ({host})",
                explanation="ลิงก์นี้พาผู้ใช้งานไปยังหน้าล็อกอินของระบบภายนอก ทำให้ประชาชนทั่วไปเปิดดูเนื้อหาไม่ได้",
                location_detail=f'ข้อความบนปุ่ม/ลิงก์: "{anchor_text}"',
                root_cause=f"ลิงก์ปลายทางชี้ไปยังโดเมนยืนยันตัวตน '{host}' โดยตรง",
                page_url=page_url, target_url=full_href, owner=owner,
                action_tip="1) แก้ไขลิงก์ที่ปุ่มดังกล่าวให้เป็นลิงก์สาธารณะ 2) หรือดาวน์โหลดเอกสารมาอัปโหลดขึ้นเว็บไซต์หน่วยงานโดยตรง",
            ))

    return findings


def check_file_integrity(
    session: requests.Session,
    site: Dict[str, Any],
    file_url: str,
    source_page_url: str,
    anchor_text: str,
    global_cfg: Dict[str, Any],
    sec_rules: Dict[str, Any],
) -> Tuple[bool, Optional[Finding]]:
    owner = site.get("owner_default", "IT_INFRA")
    timeout = int(global_cfg.get("request_timeout_sec", 30))
    max_retries = int(global_cfg.get("max_retries", 3))
    backoff = float(global_cfg.get("retry_backoff_sec", 3))
    oversized_mb = float(global_cfg.get("oversized_file_mb", 50.0))
    loc_str = f'ข้อความบนลิงก์ดาวน์โหลด: "{anchor_text}"'

    resp, _, err = request_with_retry(
        session, file_url, timeout, max_retries, backoff,
        headers={"Referer": source_page_url}, stream=True,
    )
    if resp is None:
        return False, Finding(
            site_id=site["id"], site_name=site["name"],
            category="FILE", issue_type="เชื่อมต่อไฟล์ไม่ได้",
            severity="CRITICAL",
            title="ไม่สามารถเชื่อมต่อไฟล์ดาวน์โหลดได้",
            explanation="ผู้ใช้งานกดดาวน์โหลดไฟล์นี้ไม่ได้ เนื่องจากเซิร์ฟเวอร์ไม่ตอบสนองหรือการเชื่อมต่อขาดหาย",
            location_detail=loc_str,
            root_cause=f"เชื่อมต่อไฟล์ไม่สำเร็จหลังลองซ้ำ {max_retries} ครั้ง ({err[:160]})",
            page_url=source_page_url, target_url=file_url, owner=owner,
            action_tip="1) เปิดหน้า 'พบที่หน้า' แล้วทดสอบคลิกลิงก์ไฟล์ดังกล่าว 2) ตรวจสอบว่าเซิร์ฟเวอร์เก็บไฟล์ยังทำงานปกติหรือไม่ 3) อัปโหลดไฟล์ใหม่หากไฟล์ปลายทางเข้าไม่ได้",
        )

    try:
        if resp.status_code >= 400:
            code_hint = {
                404: "ไม่พบไฟล์ในระบบ (ไฟล์อาจถูกลบ ย้ายโฟลเดอร์ หรือพิมพ์ชื่อลิงก์ผิด)",
                403: "ระบบปฏิเสธสิทธิ์การเข้าถึงไฟล์ (Forbidden)",
                500: "เซิร์ฟเวอร์เกิดข้อผิดพลาดภายในขณะดึงไฟล์",
            }.get(resp.status_code, f"เซิร์ฟเวอร์ตอบกลับรหัสข้อผิดพลาด HTTP {resp.status_code}")
            return False, Finding(
                site_id=site["id"], site_name=site["name"],
                category="FILE", issue_type=f"ลิงก์ไฟล์เสีย (HTTP {resp.status_code})",
                severity="CRITICAL",
                title=f"ไฟล์ดาวน์โหลดเสีย เปิดไม่ได้ (HTTP {resp.status_code})",
                explanation="ลิงก์เอกสารบนหน้าเว็บไม่สามารถดาวน์โหลดได้จริง เมื่อกดเข้าไปจะพบหน้า Error",
                location_detail=loc_str,
                root_cause=f"HTTP {resp.status_code} — {code_hint}",
                page_url=source_page_url, target_url=file_url, owner=owner,
                action_tip="1) เปิดหน้าต้นทางในระบบจัดการเนื้อหา (CMS) 2) มองหาลิงก์ตามข้อความที่ระบุ 3) อัปโหลดไฟล์เอกสารใหม่และอัปเดตลิงก์ หรือลบลิงก์หากยกเลิกเอกสารแล้ว",
            )

        final_host = (urlparse(resp.url).hostname or "").lower()
        perm_hosts = {h.lower() for h in ((sec_rules.get("permission_lock_patterns") or {}).get("url_hosts") or [])}
        if final_host in perm_hosts:
            return False, Finding(
                site_id=site["id"], site_name=site["name"],
                category="FILE", issue_type="ไฟล์ติดหน้าล็อกอินขอสิทธิ์",
                severity="WARNING",
                title="ลิงก์ไฟล์ติดหน้าขอสิทธิ์ (ต้องล็อกอินก่อนเปิด)",
                explanation="ลิงก์เอกสารนี้ถูกตั้งค่าเป็นส่วนตัว เมื่อประชาชนคลิกจะถูกดีดไปหน้าให้ล็อกอินหรือขอสิทธิ์เข้าถึง",
                location_detail=loc_str,
                root_cause=f"ระบบส่งต่อ (Redirect) ไปยังหน้าล็อกอินภายนอก: {resp.url}",
                page_url=source_page_url, target_url=file_url, owner=owner,
                action_tip="1) เปิดไฟล์ต้นทาง (เช่น Google Drive / OneDrive) 2) กดแชร์แล้วเปลี่ยนสิทธิ์เป็น 'ทุกคนที่มีลิงก์สามารถดูได้' 3) ทดสอบเปิดในโหมดไม่ระบุตัวตน (Incognito)",
            )

        cl = resp.headers.get("Content-Length")
        declared_bytes = int(cl) if (cl and cl.isdigit()) else None
        if declared_bytes == 0:
            return False, Finding(
                site_id=site["id"], site_name=site["name"],
                category="FILE", issue_type="ไฟล์ว่างเปล่า (0 ไบต์)",
                severity="CRITICAL",
                title="ไฟล์เอกสารว่างเปล่า ไม่มีข้อมูล (0 ไบต์)",
                explanation="ไฟล์อยู่บนเซิร์ฟเวอร์แต่มีขนาด 0 ไบต์ ทำให้ดาวน์โหลดแล้วเปิดอ่านไม่ได้",
                location_detail=loc_str,
                root_cause="HTTP Header ระบุ Content-Length: 0 (ไฟล์อาจอัปโหลดไม่สมบูรณ์)",
                page_url=source_page_url, target_url=file_url, owner=owner,
                action_tip="1) ตรวจสอบไฟล์ต้นฉบับในเครื่อง 2) อัปโหลดไฟล์ฉบับสมบูรณ์ทับไฟล์เดิมบนเว็บไซต์",
            )

        if declared_bytes and declared_bytes > oversized_mb * 1024 * 1024:
            size_mb = declared_bytes / (1024 * 1024)
            return True, Finding(
                site_id=site["id"], site_name=site["name"],
                category="FILE", issue_type="ไฟล์ขนาดใหญ่เกินเกณฑ์",
                severity="WARNING",
                title=f"ไฟล์เอกสารมีขนาดใหญ่เกินเกณฑ์ ({size_mb:.1f} MB)",
                explanation="ไฟล์ยังเปิดใช้งานได้ปกติ แต่มีขนาดใหญ่เกินมาตรฐาน ทำให้ประชาชนที่ใช้งานผ่านมือถือดาวน์โหลดช้าหรือค้าง",
                location_detail=loc_str,
                root_cause=f"ขนาดไฟล์จริง {size_mb:.1f} MB สูงกว่าเกณฑ์มาตรฐานที่ตั้งไว้ ({oversized_mb:.0f} MB)",
                page_url=source_page_url, target_url=file_url, owner=owner,
                action_tip="1) บีบอัดขนาดไฟล์ PDF หรือลดความละเอียดภาพในเอกสาร 2) อัปโหลดไฟล์ที่บีบอัดแล้วแทนที่ไฟล์เดิม",
            )

        ctype = (resp.headers.get("Content-Type") or "").lower()
        path_lower = urlparse(file_url).path.lower()
        is_pdf = path_lower.endswith(".pdf") or "application/pdf" in ctype

        buf = bytearray()
        max_read = 10 * 1024 * 1024 if is_pdf else 64 * 1024
        for ch in resp.iter_content(chunk_size=16384):
            if ch:
                buf.extend(ch)
                if len(buf) >= max_read:
                    break

        if not buf:
            return False, Finding(
                site_id=site["id"], site_name=site["name"],
                category="FILE", issue_type="ไฟล์ว่างเปล่า",
                severity="CRITICAL",
                title="ไฟล์เอกสารว่างเปล่า (ไม่ได้รับข้อมูล)",
                explanation="เซิร์ฟเวอร์ตอบกลับสำเร็จแต่ไม่ส่งเนื้อหาไฟล์กลับมา ทำให้ไม่สามารถเปิดอ่านได้",
                location_detail=loc_str,
                root_cause=f"ขนาดข้อมูลที่ดาวน์โหลดได้คือ 0 ไบต์ (Content-Type: {ctype or '-'})",
                page_url=source_page_url, target_url=file_url, owner=owner,
                action_tip="ตรวจสอบไฟล์ต้นทางบนเซิร์ฟเวอร์แล้วอัปโหลดไฟล์ใหม่แทน",
            )

        head = bytes(buf[:1024]).lstrip().lower()
        if is_pdf:
            if b"%pdf" not in head:
                is_html = b"<html" in head or b"<!doctype html" in head
                return False, Finding(
                    site_id=site["id"], site_name=site["name"],
                    category="FILE", issue_type="ไฟล์ PDF เสียหาย",
                    severity="CRITICAL",
                    title="ไฟล์ PDF เสียหาย (โครงสร้างไม่ใช่ไฟล์ PDF จริง)",
                    explanation="ลิงก์ลงท้ายด้วย .pdf แต่ข้อมูลที่ส่งกลับมาไม่ใช่ไฟล์ PDF ทำให้เปิดอ่านเอกสารไม่ได้",
                    location_detail=loc_str,
                    root_cause=f"ส่วนหัวไฟล์ไม่มีรหัสมาตรฐาน %PDF (Content-Type: {ctype or '-'}" + (" — คาดว่าถูกส่งกลับมาเป็นหน้า HTML Error/Login" if is_html else "") + ")",
                    page_url=source_page_url, target_url=file_url, owner=owner,
                    action_tip="1) ลองเปิดลิงก์ไฟล์โดยตรงเพื่อดูว่าเด้งไปหน้า Error หรือไม่ 2) ส่งออกไฟล์ต้นฉบับเป็น PDF ใหม่แล้วอัปโหลดขึ้นเว็บแทน",
                )
            if HAS_PYPDF and len(buf) < 10 * 1024 * 1024:
                try:
                    reader = PdfReader(io.BytesIO(bytes(buf)), strict=False)
                    if not reader.is_encrypted and len(reader.pages) < 1:
                        return False, Finding(
                            site_id=site["id"], site_name=site["name"],
                            category="FILE", issue_type="ไฟล์ PDF ไม่มีหน้าเอกสาร",
                            severity="CRITICAL",
                            title="ไฟล์ PDF ไม่มีหน้าเอกสาร (0 หน้า)",
                            explanation="ดาวน์โหลดไฟล์ได้แต่ข้างในไม่มีหน้าเอกสารใด ๆ",
                            location_detail=loc_str,
                            root_cause="ตรวจสอบโครงสร้างด้วย pypdf พบจำนวนหน้าเอกสารเท่ากับ 0",
                            page_url=source_page_url, target_url=file_url, owner=owner,
                            action_tip="บันทึกไฟล์ PDF ใหม่จากเอกสารต้นฉบับแล้วอัปโหลดแทนไฟล์เดิม",
                        )
                except Exception as exc:
                    return False, Finding(
                        site_id=site["id"], site_name=site["name"],
                        category="FILE", issue_type="ไฟล์ PDF เสียหายเปิดอ่านไม่ได้",
                        severity="CRITICAL",
                        title="ไฟล์ PDF เสียหาย เปิดอ่านไม่ได้",
                        explanation="โครงสร้างภายในของไฟล์ PDF ชำรุด ทำให้โปรแกรมอ่านเอกสารเปิดไม่ได้",
                        location_detail=loc_str,
                        root_cause=f"ตัวอ่าน PDF แจ้งข้อผิดพลาด: {str(exc)[:140]}",
                        page_url=source_page_url, target_url=file_url, owner=owner,
                        action_tip="เปิดเช็กไฟล์ต้นฉบับแล้ว Save As / Export เป็น PDF ใหม่อีกครั้ง จากนั้นอัปโหลดแทน",
                    )

        if path_lower.endswith((".docx", ".xlsx", ".pptx", ".zip")) and not bytes(buf[:4]).startswith(b"PK"):
            ext = Path(path_lower).suffix.upper()
            return False, Finding(
                site_id=site["id"], site_name=site["name"],
                category="FILE", issue_type=f"ไฟล์ {ext} เสียหาย",
                severity="CRITICAL",
                title=f"ไฟล์ {ext} เสียหาย เปิดไม่ได้",
                explanation=f"ข้อมูลที่ดาวน์โหลดได้ไม่ตรงกับโครงสร้างไฟล์ {ext} มาตรฐาน (อาจเป็นหน้า Error หรือไฟล์อัปโหลดไม่สมบูรณ์)",
                location_detail=loc_str,
                root_cause=f"ส่วนหัวไฟล์ไม่ขึ้นต้นด้วยรหัส PK (Content-Type: {ctype or '-'})",
                page_url=source_page_url, target_url=file_url, owner=owner,
                action_tip="ทดสอบเปิดไฟล์ต้นฉบับในเครื่องแล้วอัปโหลดขึ้นเว็บไซต์ใหม่",
            )

        return True, None
    finally:
        resp.close()


def check_cloaking(
    site: Dict[str, Any],
    global_cfg: Dict[str, Any],
    sec_rules: Dict[str, Any],
    whitelist: Dict[str, Any],
    verify_ssl: bool = True,
) -> List[Finding]:
    findings: List[Finding] = []
    base_url = site["base_url"]
    base_host = (urlparse(base_url).hostname or "").lower()
    timeout = int(global_cfg.get("request_timeout_sec", 30))
    uas = global_cfg.get("user_agents") or {}
    allowed_phrases = whitelist.get("allowed_context_phrases") or []
    gambling_kws = sec_rules.get("gambling_keywords") or []

    probes = [
        ("Googlebot", {"User-Agent": uas.get("googlebot", "Googlebot/2.1")}),
        ("Mobile + Google Referer", {
            "User-Agent": uas.get("mobile", "Mozilla/5.0 (iPhone)"),
            "Referer": "https://www.google.com/",
        }),
    ]

    for probe_name, headers in probes:
        try:
            resp = requests.get(
                base_url, headers=headers, timeout=timeout, allow_redirects=True, verify=verify_ssl
            )
            final_host = (urlparse(resp.url).hostname or "").lower()
            if final_host and not is_same_org_host(final_host, base_host):
                findings.append(Finding(
                    site_id=site["id"], site_name=site["name"],
                    category="SECURITY", issue_type="Cloaking / Redirect ผิดปกติ",
                    severity="CRITICAL",
                    title=f"ตรวจพบการดีดออกนอกโดเมนเมื่อเข้าผ่าน {probe_name}",
                    explanation="เมื่อจำลองการเข้าเว็บจาก Google หรือมือถือ ระบบถูกส่งต่อออกไปยังเว็บไซต์อื่น ซึ่งเข้าข่ายถูกฝังสคริปต์ Redirect แฝง",
                    location_detail=f"โหมดจำลองการเข้าถึง: {probe_name}",
                    root_cause=f"โดเมนปลายทางเปลี่ยนจาก {base_host} ไปยัง {final_host}",
                    page_url=base_url, target_url=resp.url, owner=site.get("owner_default", "IT_INFRA"),
                    action_tip="ตรวจสอบไฟล์ .htaccess, nginx config และไฟล์ index.php ของเซิร์ฟเวอร์เพื่อตรวจหาสคริปต์ดัก User-Agent/Referer ด่วน",
                ))
                continue

            cleaned_text = strip_allowed_phrases(strip_code_hashes(resp.text), allowed_phrases)
            cleaned_lower = cleaned_text.lower()
            hits = [kw for kw in gambling_kws if match_keyword(cleaned_lower, kw)]
            if hits:
                snippet = extract_snippet(cleaned_text, hits[0], radius=50)
                findings.append(Finding(
                    site_id=site["id"], site_name=site["name"],
                    category="SECURITY", issue_type="สงสัย Cloaking เว็บพนัน",
                    severity="CRITICAL",
                    title=f"สงสัยการแฝงหน้าเว็บพนันเฉพาะ {probe_name} ({', '.join(hits[:4])})",
                    explanation="เมื่อจำลองเป็นบอทค้นหาหรือผู้ใช้จาก Google ระบบตอบกลับเนื้อหาที่มีคำต้องห้ามเว็บพนัน (การซ่อนหน้าแฮ็กแบบ Cloaking)",
                    location_detail=f'โหมดจำลอง: {probe_name} | บริบทที่พบ: "{snippet}"',
                    root_cause=f"พบคำต้องห้ามเว็บพนันในผลตอบกลับของ {probe_name}: {', '.join(hits[:6])}",
                    page_url=base_url, owner=site.get("owner_default", "IT_INFRA"),
                    action_tip="แจ้งฝ่ายความมั่นคงปลอดภัยและผู้ดูแลเซิร์ฟเวอร์ตรวจสอบไฟล์ระบบ CMS/PHP ที่ถูกดัดแปลงโดยด่วน",
                ))
        except Exception:
            pass
    return findings


def check_and_collect_sitemap(
    session: requests.Session,
    site: Dict[str, Any],
    base_hostname: str,
    timeout: int,
    sec_rules: Dict[str, Any],
    check_security: bool = True,
    collect_urls: bool = True,
    max_sitemap_urls: int = 5000,
) -> Tuple[List[Finding], List[str]]:
    findings: List[Finding] = []
    collected: List[str] = []
    seen_sitemaps: Set[str] = set()
    parsed = urlparse(site["base_url"])
    sitemap_queue = deque([f"{parsed.scheme}://{parsed.netloc}/sitemap.xml"])
    gambling_kws = sec_rules.get("gambling_keywords") or []
    bad_urls: List[Tuple[str, str]] = []

    while sitemap_queue and len(seen_sitemaps) < 12:
        sm_url = sitemap_queue.popleft()
        if sm_url in seen_sitemaps:
            continue
        seen_sitemaps.add(sm_url)
        try:
            resp = session.get(sm_url, timeout=min(timeout, 15), allow_redirects=True)
            if resp.status_code != 200 or "<loc>" not in resp.text.lower():
                continue
            root = ET.fromstring(resp.text[:3 * 1024 * 1024].encode("utf-8", errors="ignore"))
            root_tag = root.tag.lower()
            is_index = root_tag.endswith("sitemapindex")
            for el in root.iter():
                if el.tag.lower().endswith("loc") and el.text:
                    u = el.text.strip()
                    try:
                        p = urlparse(u)
                    except ValueError:
                        continue
                    u_host = (p.hostname or "").lower()
                    if is_index and u.lower().endswith(".xml") and is_same_org_host(u_host, base_hostname):
                        sitemap_queue.append(u)
                        continue
                    if check_security and u_host and not is_same_org_host(u_host, base_hostname):
                        if any(match_keyword(unquote(u).lower(), kw) for kw in gambling_kws):
                            bad_urls.append((sm_url, u))
                    elif collect_urls and p.scheme in ("http", "https") and is_same_org_host(u_host, base_hostname):
                        if len(collected) < max_sitemap_urls:
                            collected.append(normalize_url(u))
        except Exception:
            pass

    if bad_urls:
        sm_src, first_bad = bad_urls[0]
        findings.append(Finding(
            site_id=site["id"], site_name=site["name"],
            category="SECURITY", issue_type="ลิงก์ต้องสงสัยใน Sitemap",
            severity="WARNING",
            title=f"พบลิงก์ต้องสงสัยแทรกในไฟล์ sitemap.xml ({len(bad_urls)} รายการ)",
            explanation="ไฟล์แผนผังเว็บไซต์ (sitemap.xml) มีลิงก์แปลกปลอมแทรกอยู่ อาจทำให้ Google นำหน้าสแปมไปแสดงในผลการค้นหา",
            location_detail=f"ไฟล์แผนผังเว็บ: {sm_src}",
            root_cause=f"พบ URL ภายนอกที่มีคำต้องห้ามจำนวน {len(bad_urls)} รายการ ตัวอย่างแรก: {first_bad}",
            page_url=sm_src, target_url=first_bad, owner=site.get("owner_default", "IT_INFRA"),
            action_tip="1) เปิดตรวจไฟล์ sitemap.xml บนเซิร์ฟเวอร์ 2) ลบลิงก์แปลกปลอมและสร้าง Sitemap ใหม่ 3) ตรวจสอบสิทธิ์การเขียนไฟล์บนเซิร์ฟเวอร์",
        ))
    return findings, collected


def fetch_and_inspect_page(
    session: requests.Session,
    site: Dict[str, Any],
    url: str,
    depth: int,
    parent_url: str,
    anchor_text: str,
    base_norm: str,
    base_hostname: str,
    allowed_hosts: Set[str],
    global_cfg: Dict[str, Any],
    sec_rules: Dict[str, Any],
    whitelist: Dict[str, Any],
    ignored_urls: Set[str],
    ignored_url_rxs: List[re.Pattern],
    ignored_title_rxs: List[re.Pattern],
    short_link_cache: Dict[str, Tuple[str, int, str]],
    short_link_lock: threading.Lock,
) -> Dict[str, Any]:
    timeout = int(global_cfg.get("request_timeout_sec", 30))
    max_retries = int(global_cfg.get("max_retries", 3))
    backoff = float(global_cfg.get("retry_backoff_sec", 3))
    slow_sec = float(global_cfg.get("slow_page_threshold_sec", 8.0))
    owner = site.get("owner_default", "IT_INFRA")

    out: Dict[str, Any] = {
        "url": url,
        "depth": depth,
        "ok": False,
        "skipped_demo": False,
        "skipped_demo_links": 0,
        "elapsed": None,
        "landing_text": "",
        "findings": [],
        "child_pages": [],
        "child_files": [],
        "final_host": "",
        "client_redirect_hosts": [],
        "diag": None,
    }

    resp, elapsed, err = request_with_retry(
        session, url, timeout, max_retries, backoff,
        headers={"Referer": parent_url} if parent_url else None,
    )
    if resp is None:
        loc_info = f'คลิกมาจากปุ่ม/ลิงก์: "{anchor_text}"' if parent_url else "หน้าแรกหลักของเว็บไซต์ (Base URL)"
        out["findings"].append(Finding(
            site_id=site["id"], site_name=site["name"],
            category="PAGE", issue_type="เชื่อมต่อหน้าเว็บไม่ได้",
            severity="CRITICAL",
            title="ไม่สามารถเชื่อมต่อหน้าเว็บได้",
            explanation="ผู้ใช้งานไม่สามารถเปิดหน้าเว็บนี้ได้ เนื่องจากเซิร์ฟเวอร์ไม่ตอบสนองหรือหมดเวลาการเชื่อมต่อ",
            location_detail=loc_info,
            root_cause=f"เชื่อมต่อไม่สำเร็จหลังลองซ้ำ {max_retries} ครั้ง ({err[:160]})",
            page_url=parent_url or url,
            target_url=url if parent_url else "",
            owner=owner,
            action_tip="1) ลองเปิดลิงก์ด้วยเบราว์เซอร์เพื่อยืนยันอาการ 2) ตรวจสอบสถานะเซิร์ฟเวอร์ ไฟร์วอลล์ หรือชื่อโดเมนของหน้านี้",
        ))
        return out

    try:
        out["elapsed"] = elapsed
        out["final_host"] = (urlparse(resp.url).hostname or "").lower()

        if url != base_norm and is_ignored_url(resp.url, ignored_urls, ignored_url_rxs):
            out["skipped_demo"] = True
            return out

        if resp.status_code >= 400:
            code_desc = {
                404: "ไม่พบหน้าเว็บนี้ในระบบ (Page Not Found)",
                403: "ไม่มีสิทธิ์เข้าถึงหน้าเว็บนี้ (Forbidden)",
                500: "เซิร์ฟเวอร์เกิดข้อผิดพลาดภายใน (Internal Server Error)",
                502: "เซิร์ฟเวอร์ปลายทางส่งข้อมูลผิดพลาด (Bad Gateway)",
                503: "ระบบไม่พร้อมให้บริการชั่วคราว (Service Unavailable)",
            }.get(resp.status_code, f"เซิร์ฟเวอร์ตอบกลับรหัสข้อผิดพลาด HTTP {resp.status_code}")
            loc_info = f'คลิกมาจากปุ่ม/ลิงก์: "{anchor_text}"' if parent_url else "หน้าแรกหลักของเว็บไซต์ (Base URL)"
            out["findings"].append(Finding(
                site_id=site["id"], site_name=site["name"],
                category="PAGE", issue_type=f"ลิงก์หน้าเว็บเสีย (HTTP {resp.status_code})",
                severity="CRITICAL" if url == base_norm or resp.status_code >= 500 else "WARNING",
                title=f"ลิงก์หน้าเว็บเสีย เปิดไม่ได้ (HTTP {resp.status_code})",
                explanation="ผู้ใช้งานคลิกลิงก์แล้วไม่สามารถเปิดหน้าปลายทางได้ ทำให้เจอหน้าแจ้งข้อผิดพลาดแทนข้อมูลที่ต้องการ",
                location_detail=loc_info,
                root_cause=f"HTTP {resp.status_code} — {code_desc}",
                page_url=parent_url or url,
                target_url=url,
                owner=owner,
                action_tip="1) เปิดหน้า 'พบที่หน้า' แล้วมองหาปุ่มหรือข้อความตาม 'จุดที่พบ' 2) แก้ไขลิงก์ให้ชี้ไปหน้าที่ถูกต้อง หรือลบลิงก์ออกหากยกเลิกหน้านี้แล้ว",
            ))
            return out

        ctype = (resp.headers.get("Content-Type") or "").lower()
        if ctype and "html" not in ctype and "xhtml" not in ctype:
            out["ok"] = True
            if url == base_norm:
                out["diag"] = {
                    "status_code": resp.status_code,
                    "final_url": resp.url,
                    "content_type": ctype,
                    "html_len": len(resp.content or b""),
                    "title": "",
                    "a_total": 0,
                    "a_same_host": 0,
                    "a_other_host": 0,
                    "sample_other_hosts": [],
                    "iframe_srcs": [],
                    "meta_refresh_url": "",
                    "js_redirect_url": "",
                    "body_preview": (resp.text or "")[:200],
                }
            return out

        if "charset=" not in ctype or (resp.encoding or "").lower() in ("iso-8859-1", "latin-1"):
            resp.encoding = resp.apparent_encoding or "utf-8"

        raw_html = resp.text or ""
        soup = BeautifulSoup(raw_html, "html.parser")
        title_txt = re.sub(r"\s+", " ", (soup.title.get_text(" ", strip=True) if soup.title else "")).strip()

        if url != base_norm and title_txt and any(rx.search(title_txt) for rx in ignored_title_rxs):
            out["skipped_demo"] = True
            return out

        out["ok"] = True
        if elapsed > slow_sec:
            out["findings"].append(Finding(
                site_id=site["id"], site_name=site["name"],
                category="PERF_SSL", issue_type="หน้าเว็บโหลดช้า",
                severity="WARNING",
                title=f"หน้าเว็บโหลดช้ากว่ามาตรฐาน ({elapsed:.2f} วินาที)",
                explanation="หน้าเว็บเปิดได้แต่ใช้เวลารอนานเกินเกณฑ์ อาจทำให้ประชาชนปิดหน้าเว็บหนีหรือใช้งานบนมือถือติดขัด",
                location_detail=f"เวลาตอบสนองจริง: {elapsed:.2f} วินาที (เกณฑ์มาตรฐานไม่เกิน {slow_sec:.1f} วินาที)",
                root_cause=f"เซิร์ฟเวอร์ตอบสนองช้ากว่าเกณฑ์ {elapsed - slow_sec:.2f} วินาที",
                page_url=url, owner=owner,
                action_tip="1) ตรวจสอบขนาดรูปภาพหรือไฟล์สื่อขนาดใหญ่ในหน้านี้ 2) ตรวจสอบความเร็วคิวรีฐานข้อมูลและการตั้งค่าแคช (Cache) บนเซิร์ฟเวอร์",
            ))

        if url == base_norm:
            out["landing_text"] = soup.get_text(" ", strip=True)

        base_tag = soup.find("base", href=True)
        link_base = urljoin(resp.url, (base_tag.get("href") or "").strip()) if base_tag else resp.url

        out["findings"].extend(
            check_security_on_page(
                session, site, url, soup, sec_rules, whitelist,
                short_link_cache, short_link_lock, timeout,
            )
        )

        effective_hosts = set(allowed_hosts)
        if out["final_host"] and (
            out["final_host"] in allowed_hosts
            or (url == base_norm and is_same_org_host(out["final_host"], base_hostname))
        ):
            effective_hosts.update(host_variants(out["final_host"]))

        a_tags = soup.find_all("a", href=True)
        same_host_links = 0
        other_host_links = 0
        other_hosts_counter: Counter = Counter()

        for a in a_tags:
            raw_href = (a.get("href") or "").strip()
            if not raw_href or raw_href.startswith(("#", "javascript:", "mailto:", "tel:")):
                continue
            try:
                full_href = normalize_url(urljoin(link_base, raw_href))
                parsed = urlparse(full_href)
            except ValueError:
                continue
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                continue

            if is_ignored_url(full_href, ignored_urls, ignored_url_rxs):
                out["skipped_demo_links"] += 1
                continue

            path_l = parsed.path.lower()
            host_l = parsed.hostname.lower()
            a_txt = describe_anchor(a)

            if any(path_l.endswith(ext) for ext in DOC_EXTENSIONS) or a.has_attr("download"):
                out["child_files"].append((full_href, a_txt))
                continue

            if any(path_l.endswith(ext) for ext in MEDIA_SKIP_EXTS):
                continue

            if host_l in effective_hosts:
                same_host_links += 1
                out["child_pages"].append((full_href, a_txt))
            else:
                other_host_links += 1
                other_hosts_counter[host_l] += 1

        meta_redir, js_redir = detect_client_redirect(soup, link_base)
        iframe_srcs: List[str] = []
        if url == base_norm or len(a_tags) <= 5:
            for label, cand in (("[Meta Refresh]", meta_redir), ("[JS Redirect]", js_redir)):
                if not cand or is_ignored_url(cand, ignored_urls, ignored_url_rxs):
                    continue
                try:
                    c_host = (urlparse(cand).hostname or "").lower()
                except ValueError:
                    continue
                if c_host and is_same_org_host(c_host, base_hostname):
                    if c_host not in effective_hosts:
                        effective_hosts.update(host_variants(c_host))
                        out["client_redirect_hosts"].append(c_host)
                    out["child_pages"].append((cand, label))

            for ifr in soup.find_all("iframe", src=True):
                src = (ifr.get("src") or "").strip()
                if not src or src.startswith(("about:", "javascript:")):
                    continue
                try:
                    full_ifr = normalize_url(urljoin(link_base, src))
                    ifr_host = (urlparse(full_ifr).hostname or "").lower()
                except ValueError:
                    continue
                if is_ignored_url(full_ifr, ignored_urls, ignored_url_rxs):
                    out["skipped_demo_links"] += 1
                    continue
                iframe_srcs.append(full_ifr)
                if ifr_host and is_same_org_host(ifr_host, base_hostname):
                    if ifr_host not in effective_hosts:
                        effective_hosts.update(host_variants(ifr_host))
                        out["client_redirect_hosts"].append(ifr_host)
                    out["child_pages"].append((full_ifr, "[iframe]"))

        if url == base_norm:
            vis_preview = re.sub(r"\s+", " ", soup.get_text(" ", strip=True)).strip()
            body_preview = (vis_preview[:220] if vis_preview else re.sub(r"\s+", " ", raw_html).strip()[:220])
            out["diag"] = {
                "status_code": resp.status_code,
                "final_url": resp.url,
                "content_type": ctype or "-",
                "html_len": len(raw_html),
                "title": title_txt[:120],
                "a_total": len(a_tags),
                "a_same_host": same_host_links,
                "a_other_host": other_host_links,
                "sample_other_hosts": [h for h, _ in other_hosts_counter.most_common(4)],
                "iframe_srcs": iframe_srcs[:3],
                "meta_refresh_url": meta_redir,
                "js_redirect_url": js_redir,
                "body_preview": body_preview,
            }

        return out
    finally:
        resp.close()


def scan_site(
    site: Dict[str, Any],
    global_cfg: Dict[str, Any],
    sec_rules: Dict[str, Any],
    whitelist: Dict[str, Any],
) -> SiteResult:
    t_site_start = time.monotonic()
    result = SiteResult(site_id=site["id"], site_name=site["name"], base_url=site["base_url"])
    crawl_cfg = site.get("crawl") or {}

    max_pages = int(crawl_cfg.get("max_pages", 0))
    max_depth = int(crawl_cfg.get("max_depth", 0))
    max_files = int(crawl_cfg.get("max_files", 0))
    max_scan_minutes = float(crawl_cfg.get("max_scan_minutes", 45))
    max_variants_per_path = int(crawl_cfg.get("max_variants_per_path", 50))

    max_workers = int(global_cfg.get("max_workers", 5))
    timeout = int(global_cfg.get("request_timeout_sec", 30))
    owner = site.get("owner_default", "IT_INFRA")

    ignored_urls = {normalize_url(u) for u in (whitelist.get("ignored_urls") or [])}
    ignored_url_rxs = compile_regex_list(whitelist.get("ignored_url_patterns") or [])
    ignored_title_rxs = compile_regex_list(whitelist.get("ignored_page_title_patterns") or [])

    # 1. ตรวจ SSL และตรวจว่าต้องเปิดโหมดผ่อนผัน SSL Chain หรือไม่
    ssl_verify_ok = True
    if crawl_cfg.get("check_ssl", True):
        result.ssl_checked = 1
        days_left, verify_ok, ssl_err = inspect_ssl(site["base_url"])
        result.ssl_days_left = days_left
        ssl_verify_ok = verify_ok
        if not verify_ok:
            result.ssl_chain_incomplete = True
            print(
                f"[{site['id']}] พบปัญหา SSL Chain ไม่สมบูรณ์ ({ssl_err[:100]}) -> บันทึก WARNING และเปิดโหมดผ่อนผันเพื่อสแกนหน้าเว็บต่อ",
                flush=True,
            )
            result.findings.append(Finding(
                site_id=site["id"], site_name=site["name"],
                category="PERF_SSL", issue_type="ใบรับรอง SSL ไม่ครบห่วงโซ่",
                severity="WARNING",
                title="ใบรับรอง SSL ติดตั้งไม่ครบห่วงโซ่ (ขาด Intermediate Certificate)",
                explanation="เบราว์เซอร์ทั่วไปอาจเปิดดูเว็บได้ปกติ แต่โปรแกรมตรวจสอบ ระบบ API หรืออุปกรณ์บางรุ่นจะแจ้งเตือนไม่ปลอดภัยและเชื่อมต่อไม่ได้ (ระบบตรวจสอบได้เปิดโหมดผ่อนผันชั่วคราวเพื่อสแกนหน้าเว็บต่อให้แล้ว)",
                location_detail=f"โดเมนหลัก: {urlparse(site['base_url']).hostname}" + (f" | อายุใบรับรองเหลือ {days_left} วัน" if days_left is not None else ""),
                root_cause=f"SSLCertVerificationError: {ssl_err[:180]}",
                page_url=site["base_url"], owner="IT_INFRA",
                action_tip="แจ้งผู้ดูแลเซิร์ฟเวอร์ (IT Infra) ติดตั้ง Intermediate Certificate (Full Chain) ให้ครบถ้วนบน Web Server (เช่น Apache / Nginx / IIS)",
            ))

        warn_days = int(sec_rules.get("ssl_warning_days", 30))
        if days_left is not None and days_left <= warn_days:
            result.findings.append(Finding(
                site_id=site["id"], site_name=site["name"],
                category="PERF_SSL", issue_type="ใบรับรอง SSL ใกล้หมดอายุ",
                severity="CRITICAL" if days_left <= 7 else "WARNING",
                title=f"ใบรับรองความปลอดภัย SSL ใกล้หมดอายุ (เหลือ {days_left} วัน)",
                explanation="หากใบรับรอง SSL หมดอายุ เบราว์เซอร์จะขึ้นหน้าจอเตือนสีแดงว่าไม่ปลอดภัย ทำให้ประชาชนเข้าใช้งานเว็บไม่ได้",
                location_detail=f"โดเมนหลัก: {urlparse(site['base_url']).hostname}",
                root_cause=f"ใบรับรอง HTTPS ของ {site['base_url']} จะหมดอายุในอีก {days_left} วัน (เกณฑ์แจ้งเตือน ≤ {warn_days} วัน)",
                page_url=site["base_url"], owner="IT_INFRA",
                action_tip="แจ้งทีมโครงสร้างพื้นฐาน (IT Infra) ดำเนินการต่ออายุและติดตั้งใบรับรอง SSL ก่อนวันหมดอายุ",
            ))

    desktop_ua = (global_cfg.get("user_agents") or {}).get("desktop", "DOH-Anamai-Watchdog/2.0")
    session = create_session(desktop_ua, max_workers=max_workers, verify_ssl=ssl_verify_ok)
    short_link_cache: Dict[str, Tuple[str, int, str]] = {}
    short_link_lock = threading.Lock()

    # 2. เตรียมคิวและดึง URL เพิ่มเติมจาก sitemap.xml
    base_norm = normalize_url(site["base_url"])
    base_hostname = (urlparse(base_norm).hostname or "").lower()
    allowed_hosts = host_variants(base_hostname)
    queue = deque([(base_norm, 0, "", "หน้าแรกหลัก")])
    visited: Set[str] = {base_norm}
    path_variant_counter: Counter = Counter()
    discovered_files: Dict[str, Tuple[str, str]] = {}
    response_times: List[float] = []
    landing_text = ""
    landing_diag: Optional[Dict[str, Any]] = None

    if crawl_cfg.get("check_sitemap", False) or crawl_cfg.get("seed_from_sitemap", True):
        sm_findings, sm_urls = check_and_collect_sitemap(
            session, site, base_hostname, timeout, sec_rules,
            check_security=bool(crawl_cfg.get("check_sitemap", False)),
            collect_urls=bool(crawl_cfg.get("seed_from_sitemap", True)),
        )
        result.findings.extend(sm_findings)
        for u in sm_urls:
            if u in visited:
                continue
            if is_ignored_url(u, ignored_urls, ignored_url_rxs):
                result.skipped_demo_items += 1
                continue
            p = urlparse(u)
            if any(p.path.lower().endswith(ext) for ext in DOC_EXTENSIONS):
                if u not in discovered_files and (max_files <= 0 or len(discovered_files) < max_files):
                    discovered_files[u] = (base_norm, "[จาก sitemap.xml]")
                continue
            if any(p.path.lower().endswith(ext) for ext in MEDIA_SKIP_EXTS):
                continue
            if p.hostname:
                allowed_hosts.update(host_variants(p.hostname))
            visited.add(u)
            queue.append((u, 1, base_norm, "[จาก sitemap.xml]"))
        if sm_urls:
            print(f"[{site['id']}] พบ URL จาก sitemap.xml เพิ่มเติม {len(sm_urls)} รายการ", flush=True)

    limit_pages_txt = "ไม่จำกัด" if max_pages <= 0 else f"{max_pages} หน้า"
    limit_depth_txt = "ไม่จำกัด" if max_depth <= 0 else f"ลึก {max_depth}"
    print(
        f"[{site['id']}] เริ่มสแกน {site['base_url']} (หน้า={limit_pages_txt}, ระดับ={limit_depth_txt}, workers={max_workers}, ssl_verify={ssl_verify_ok})",
        flush=True,
    )

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        while queue:
            if max_pages > 0 and result.pages_scanned >= max_pages:
                break
            if max_scan_minutes > 0 and (time.monotonic() - t_site_start) >= max_scan_minutes * 60:
                result.stopped_by_time_limit = True
                print(f"[{site['id']}] ครบกำหนดเวลาสแกนสูงสุด {max_scan_minutes:.0f} นาที หยุดกวาดหน้าเพิ่มเติม", flush=True)
                break

            batch_limit = max_workers * 2
            if max_pages > 0:
                batch_limit = min(batch_limit, max_pages - result.pages_scanned)

            batch = []
            while queue and len(batch) < batch_limit:
                item = queue.popleft()
                if item[0] != base_norm and is_ignored_url(item[0], ignored_urls, ignored_url_rxs):
                    result.skipped_demo_items += 1
                    continue
                batch.append(item)

            if not batch:
                continue

            futs = [
                executor.submit(
                    fetch_and_inspect_page,
                    session, site, u, d, p_u, a_t, base_norm, base_hostname, allowed_hosts,
                    global_cfg, sec_rules, whitelist,
                    ignored_urls, ignored_url_rxs, ignored_title_rxs,
                    short_link_cache, short_link_lock,
                )
                for (u, d, p_u, a_t) in batch
            ]

            for fut in as_completed(futs):
                page_res = fut.result()
                result.skipped_demo_items += page_res.get("skipped_demo_links", 0)
                if page_res.get("skipped_demo"):
                    result.skipped_demo_items += 1
                    continue

                result.pages_scanned += 1
                if page_res["elapsed"] is not None:
                    response_times.append(page_res["elapsed"])
                if page_res["ok"]:
                    result.pages_ok += 1
                if page_res["url"] == base_norm:
                    if page_res["landing_text"]:
                        landing_text = page_res["landing_text"]
                    if page_res["final_host"] and is_same_org_host(page_res["final_host"], base_hostname):
                        allowed_hosts.update(host_variants(page_res["final_host"]))
                    for ch_host in page_res["client_redirect_hosts"]:
                        if is_same_org_host(ch_host, base_hostname):
                            allowed_hosts.update(host_variants(ch_host))
                    if page_res["diag"] is not None:
                        landing_diag = page_res["diag"]
                        print(
                            f"[{site['id']}] ผลตรวจหน้าแรก: {json.dumps(landing_diag, ensure_ascii=False)}",
                            flush=True,
                        )
                elif page_res["client_redirect_hosts"]:
                    for ch_host in page_res["client_redirect_hosts"]:
                        if is_same_org_host(ch_host, base_hostname):
                            allowed_hosts.update(host_variants(ch_host))

                result.findings.extend(page_res["findings"])

                for f_url, f_anchor in page_res["child_files"]:
                    if is_ignored_url(f_url, ignored_urls, ignored_url_rxs):
                        result.skipped_demo_items += 1
                        continue
                    if f_url not in discovered_files:
                        if max_files <= 0 or len(discovered_files) < max_files:
                            discovered_files[f_url] = (page_res["url"], f_anchor)

                next_depth = page_res["depth"] + 1
                if max_depth <= 0 or next_depth <= max_depth:
                    for c_url, c_anchor in page_res["child_pages"]:
                        if c_url in visited:
                            continue
                        if is_ignored_url(c_url, ignored_urls, ignored_url_rxs):
                            result.skipped_demo_items += 1
                            continue
                        parsed_c = urlparse(c_url)
                        if parsed_c.query and max_variants_per_path > 0:
                            path_key = f"{parsed_c.hostname}{parsed_c.path}"
                            if path_variant_counter[path_key] >= max_variants_per_path:
                                continue
                            path_variant_counter[path_key] += 1
                        visited.add(c_url)
                        queue.append((c_url, next_depth, page_res["url"], c_anchor))

            if result.pages_scanned % 50 < len(batch):
                print(
                    f"[{site['id']}] ความคืบหน้า: สแกนแล้ว {result.pages_scanned} หน้า "
                    f"(รอคิว {len(queue)} หน้า | พบไฟล์ {len(discovered_files)} ไฟล์ | ข้าม Demo {result.skipped_demo_items})",
                    flush=True,
                )

    # 3. ตรวจเมนูบังคับ
    if landing_text:
        missing_menus = [m for m in (site.get("mandatory_links_text") or []) if m.lower() not in landing_text.lower()]
        if missing_menus:
            result.findings.append(Finding(
                site_id=site["id"], site_name=site["name"],
                category="PAGE", issue_type="เมนูสำคัญบนหน้าแรกหายไป",
                severity="WARNING",
                title=f"ไม่พบเมนูสำคัญบนหน้าแรก ({len(missing_menus)} รายการ)",
                explanation="เมนูหลักที่กำหนดไว้ว่าต้องมีบนหน้าแรกไม่ปรากฏ อาจเกิดจากการปรับแก้เทมเพลตผิดพลาดหรือเปลี่ยนชื่อเมนู",
                location_detail=f"รายการเมนูที่ไม่พบ: {', '.join(missing_menus)}",
                root_cause=f"ไม่พบข้อความเมนูบังคับบนหน้าแรกของ {base_norm}",
                page_url=base_norm, owner=owner,
                action_tip="1) ตรวจสอบแถบเมนูหน้าแรกของเว็บไซต์ 2) หากมีการเปลี่ยนชื่อเมนูอย่างเป็นทางการให้อัปเดตในไฟล์ config/sites.yaml",
            ))

    # 4. ตรวจไฟล์เอกสารทั้งหมดแบบ Parallel (จำกัด workers เพื่อไม่ให้เซิร์ฟเวอร์ timeout)
    if crawl_cfg.get("check_files", True) and discovered_files:
        file_workers = max(2, min(4, max_workers))
        print(f"[{site['id']}] กำลังตรวจไฟล์เอกสารทั้งหมด {len(discovered_files)} ไฟล์ (workers={file_workers}) ...", flush=True)
        with ThreadPoolExecutor(max_workers=file_workers) as ex:
            futs = {
                ex.submit(
                    check_file_integrity,
                    session, site, fu, src_u, a_txt, global_cfg, sec_rules,
                ): fu
                for fu, (src_u, a_txt) in discovered_files.items()
            }
            for fut in as_completed(futs):
                ok_file, f_issue = fut.result()
                result.files_checked += 1
                if ok_file:
                    result.files_ok += 1
                if f_issue:
                    result.findings.append(f_issue)

    # 5. ตรวจ Cloaking
    if crawl_cfg.get("check_cloaking", False):
        result.findings.extend(
            check_cloaking(site, global_cfg, sec_rules, whitelist, verify_ssl=ssl_verify_ok)
        )

    # 6. Self-Check
    min_pages = int(site.get("min_expected_pages", 1))
    if result.pages_ok < min_pages:
        result.status = "SCAN_FAILED"
        if landing_diag:
            other_txt = f" ({', '.join(landing_diag['sample_other_hosts'])})" if landing_diag["sample_other_hosts"] else ""
            loc_diag = (
                f"URL ปลายทาง: {landing_diag['final_url']} | HTTP {landing_diag['status_code']} "
                f"| Content-Type: {landing_diag['content_type']} | ขนาด HTML: {landing_diag['html_len']:,} ตัวอักษร "
                f"| <title>: \"{landing_diag['title'] or '(ไม่มี)'}\""
            )
            cause_diag = (
                f"เปิดหน้าเว็บสำเร็จเพียง {result.pages_ok}/{min_pages} หน้า | "
                f"พบลิงก์ <a> ทั้งหมด {landing_diag['a_total']} (โดเมนเดียวกัน {landing_diag['a_same_host']}, "
                f"โดเมนอื่น {landing_diag['a_other_host']}{other_txt}) | "
                f"iframe: {len(landing_diag['iframe_srcs'])} | "
                f"meta-refresh: {landing_diag['meta_refresh_url'] or '-'} | "
                f"js-redirect: {landing_diag['js_redirect_url'] or '-'} | "
                f"ตัวอย่างเนื้อหา: \"{landing_diag['body_preview']}\""
            )
        else:
            loc_diag = f"หน้าแรกที่ตั้งค่าไว้: {base_norm}"
            cause_diag = f"เปิดหน้าเว็บสำเร็จเพียง {result.pages_ok} หน้า จากขั้นต่ำที่กำหนดไว้ {min_pages} หน้า"

        result.findings.insert(0, Finding(
            site_id=site["id"], site_name=site["name"],
            category="PAGE", issue_type="SCAN_FAILED (ตรวจได้น้อยผิดปกติ)",
            severity="CRITICAL",
            title=f"SCAN_FAILED: กวาดหน้าสำเร็จต่ำกว่าเกณฑ์ ({result.pages_ok}/{min_pages} หน้า)",
            explanation="ระบบตรวจสอบไม่สามารถกวาดหน้าเว็บได้ตามจำนวนขั้นต่ำ อาจเกิดจากหน้าแรกเป็น Redirect/JavaScript (SPA), ลิงก์อยู่คนละโดเมนย่อย หรือติดหน้าป้องกันบอท (WAF)",
            location_detail=loc_diag,
            root_cause=cause_diag,
            page_url=base_norm, owner="IT_INFRA",
            action_tip="ดูข้อมูลในช่อง 'จุดที่พบ' และ 'สาเหตุ' ด้านบน: หากขนาด HTML เล็ก/มีข้อความให้เปิด JS แปลว่าติด WAF หรือหน้า SPA, หากพบลิงก์ไปโดเมนอื่นให้แก้ base_url เป็นโดเมนปลายทางใน config/sites.yaml",
        ))

    deduped: Dict[str, Finding] = {}
    for f in result.findings:
        deduped.setdefault(f.dedup_key, f)
    result.findings = sorted(deduped.values(), key=finding_sort_key)

    if response_times:
        result.avg_response_sec = sum(response_times) / len(response_times)
    if result.status != "SCAN_FAILED":
        if result.critical_count > 0:
            result.status = "CRITICAL"
        elif result.warning_count > 0:
            result.status = "WARNING"
        else:
            result.status = "PASS"

    result.scan_duration_sec = time.monotonic() - t_site_start
    session.close()
    print(
        f"[{site['id']}] เสร็จสิ้น ({result.scan_duration_sec:.1f}s): สถานะ={result.status} "
        f"| หน้า={result.pages_ok}/{result.pages_scanned} "
        f"| ไฟล์={result.files_ok}/{result.files_checked} "
        f"| ข้าม Demo={result.skipped_demo_items} "
        f"| CRITICAL={result.critical_count} WARNING={result.warning_count}",
        flush=True,
    )
    return result


def build_email_html(
    project_name: str,
    org_name: str,
    date_th: str,
    time_th: str,
    site_results: List[SiteResult],
    max_cards: Optional[int] = 80,
) -> str:
    all_findings = [f for s in site_results for f in s.findings]
    all_findings.sort(key=finding_sort_key)

    total_pages = sum(s.pages_scanned for s in site_results)
    ok_pages = sum(s.pages_ok for s in site_results)
    total_files = sum(s.files_checked for s in site_results)
    ok_files = sum(s.files_ok for s in site_results)
    total_ssl = sum(s.ssl_checked for s in site_results)
    total_skipped_demo = sum(s.skipped_demo_items for s in site_results)

    total_checked = total_pages + total_files
    total_ok = ok_pages + ok_files
    total_issues = len(all_findings)
    crit_total = sum(s.critical_count for s in site_results)
    warn_total = sum(s.warning_count for s in site_results)
    scan_failed = any(s.status == "SCAN_FAILED" for s in site_results)
    uptime_pct = (total_ok / total_checked * 100.0) if total_checked > 0 else 0.0

    cat_issues = Counter(f.category for f in all_findings)
    cat_cards_data = [
        ("PAGE", "เนื้อหา/หน้าเว็บ", total_pages, ok_pages, cat_issues.get("PAGE", 0)),
        ("FILE", "เอกสาร/ไฟล์แนบ", total_files, ok_files, cat_issues.get("FILE", 0)),
        ("PERF_SSL", "ความเร็วเว็บ / SSL", ok_pages + total_ssl, max(0, (ok_pages + total_ssl) - cat_issues.get("PERF_SSL", 0)), cat_issues.get("PERF_SSL", 0)),
        ("SECURITY", "ความมั่นคงปลอดภัย", ok_pages, max(0, ok_pages - cat_issues.get("SECURITY", 0)), cat_issues.get("SECURITY", 0)),
    ]

    skip_note = f" • ข้ามหน้า/ไฟล์ Demo {total_skipped_demo:,} รายการ" if total_skipped_demo > 0 else ""

    if scan_failed:
        banner_bg, banner_border, banner_fg = "#fef2f2", "#dc2626", "#991b1b"
        banner_title = f"การสแกนไม่สมบูรณ์ในบางพอร์ทัล (พบจุดผิดปกติระดับวิกฤต {crit_total} รายการ)"
        banner_sub = f"ตรวจแล้ว {total_pages:,} หน้าเว็บ / {total_files:,} ไฟล์แนบ{skip_note} กรุณาดูผลวินิจฉัยในการ์ดปัญหาด้านล่าง"
    elif crit_total > 0:
        banner_bg, banner_border, banner_fg = "#fef2f2", "#dc2626", "#991b1b"
        banner_title = f"พบจุดผิดปกติระดับวิกฤต {crit_total} รายการ (รวมทั้งหมด {total_issues} รายการ)"
        banner_sub = f"จากการตรวจสอบทั้งหมด {total_checked:,} รายการ (ความพร้อมใช้งาน {uptime_pct:.2f}%{skip_note}) กรุณาตรวจสอบและดำเนินการแก้ไขโดยด่วน"
    elif warn_total > 0:
        banner_bg, banner_border, banner_fg = "#fffbeb", "#d97706", "#92400e"
        banner_title = f"พบข้อควรระวัง {warn_total} รายการ จากการตรวจสอบทั้งหมด {total_checked:,} รายการ"
        banner_sub = f"ภาพรวมระบบพร้อมใช้งาน {uptime_pct:.2f}%{skip_note} แนะนำให้ตรวจสอบรายการแจ้งเตือนด้านล่าง"
    else:
        banner_bg, banner_border, banner_fg = "#ecfdf5", "#059669", "#065f46"
        banner_title = f"ทุกระบบพร้อมใช้งานปกติ 100% (ตรวจครบ {total_checked:,} รายการ)"
        banner_sub = f"ไม่พบลิงก์เสีย ไฟล์เสียหาย ปัญหาความเร็ว หรือความเสี่ยงด้านความมั่นคงปลอดภัย{skip_note}"

    status_styles = {
        "PASS": ("#ecfdf5", "#065f46", "ปกติ (PASS)"),
        "WARNING": ("#fffbeb", "#b45309", "ข้อควรระวัง"),
        "CRITICAL": ("#fef2f2", "#b91c1c", "วิกฤต"),
        "SCAN_FAILED": ("#450a0a", "#ffffff", "สแกนไม่สำเร็จ"),
    }

    site_rows = []
    for s in site_results:
        bg, fg, st_label = status_styles.get(s.status, ("#f1f5f9", "#334155", s.status))
        if s.ssl_days_left is not None:
            ssl_txt = f"{s.ssl_days_left} วัน" + (" (Chain!)" if s.ssl_chain_incomplete else "")
        elif s.ssl_chain_incomplete:
            ssl_txt = "Chain!"
        else:
            ssl_txt = "-"
        spd_txt = f"{s.avg_response_sec:.2f}s" if s.avg_response_sec is not None else "-"
        dur_txt = f"{s.scan_duration_sec:.0f}s"
        note_limit = ' <span style="color:#b45309;font-size:10px;">(ตัดรอบตามเวลา)</span>' if s.stopped_by_time_limit else ""
        site_rows.append(f"""
          <tr>
            <td style="padding:10px 8px; border-bottom:1px solid #e2e8f0;">
              <strong style="color:#0f172a;">{html.escape(s.site_name)}</strong>{note_limit}<br/>
              <span style="font-size:11px; color:#64748b;">{html.escape(s.base_url)}</span>
            </td>
            <td align="center" style="padding:10px 6px; border-bottom:1px solid #e2e8f0;">
              <span style="background:{bg}; color:{fg}; font-size:11px; font-weight:700; padding:3px 9px; border-radius:999px; white-space:nowrap;">{st_label}</span>
            </td>
            <td align="center" style="padding:10px 6px; border-bottom:1px solid #e2e8f0;">{s.pages_ok:,}/{s.pages_scanned:,}</td>
            <td align="center" style="padding:10px 6px; border-bottom:1px solid #e2e8f0;">{s.files_ok:,}/{s.files_checked:,}</td>
            <td align="center" style="padding:10px 6px; border-bottom:1px solid #e2e8f0;">{ssl_txt}<br/><span style="font-size:11px; color:#64748b;">{spd_txt} ({dur_txt})</span></td>
            <td align="center" style="padding:10px 6px; border-bottom:1px solid #e2e8f0;">
              <strong style="color:#dc2626;">{s.critical_count}</strong> / <strong style="color:#d97706;">{s.warning_count}</strong>
            </td>
          </tr>
        """)

    def _cat_box(cat_key: str, label: str, total_n: int, ok_n: int, err_n: int) -> str:
        _, accent, _ = CATEGORY_META.get(cat_key, (label, "#334155", "#f8fafc"))
        if cat_key == "PAGE" and scan_failed and err_n == 0:
            pill = '<span style="background:#fef2f2; color:#b91c1c; font-size:11px; font-weight:700; padding:2px 8px; border-radius:999px;">สแกนไม่สมบูรณ์</span>'
        elif err_n > 0:
            pill = f'<span style="background:#fef2f2; color:#b91c1c; font-size:11px; font-weight:700; padding:2px 8px; border-radius:999px;">พบปัญหา {err_n:,}</span>'
        else:
            pill = '<span style="background:#ecfdf5; color:#065f46; font-size:11px; font-weight:700; padding:2px 8px; border-radius:999px;">ปกติ 100%</span>'
        return f"""
          <td width="50%" valign="top" style="padding:6px;">
            <div style="background:#ffffff; border:1px solid #e2e8f0; border-top:3px solid {accent}; border-radius:10px; padding:12px 14px;">
              <table width="100%" cellspacing="0" cellpadding="0">
                <tr>
                  <td style="font-size:13px; font-weight:700; color:#0f172a;">{html.escape(label)}</td>
                  <td align="right">{pill}</td>
                </tr>
              </table>
              <div style="margin-top:8px; font-size:12px; color:#475569;">
                ตรวจแล้ว <strong>{total_n:,}</strong> รายการ &nbsp;•&nbsp; ปกติ <strong style="color:#059669;">{ok_n:,}</strong>
              </div>
            </div>
          </td>
        """

    cat_grid_html = f"""
      <table width="100%" cellspacing="0" cellpadding="0" style="border-collapse:collapse; margin-bottom:20px;">
        <tr>
          {_cat_box(*cat_cards_data[0])}
          {_cat_box(*cat_cards_data[1])}
        </tr>
        <tr>
          {_cat_box(*cat_cards_data[2])}
          {_cat_box(*cat_cards_data[3])}
        </tr>
      </table>
    """

    if scan_failed and all(s.status == "SCAN_FAILED" for s in site_results):
        kpi4_html = """
          <div style="background:#fef2f2; border:1px solid #fecaca; border-radius:10px; padding:12px 8px; text-align:center;">
            <div style="font-size:11.5px; color:#991b1b;">ความพร้อมใช้งาน</div>
            <div style="font-size:16px; font-weight:700; color:#b91c1c; margin-top:7px;">ไม่สมบูรณ์</div>
            <div style="font-size:10.5px; color:#991b1b; margin-top:2px;">สแกนไม่ครบเกณฑ์</div>
          </div>
        """
    else:
        kpi4_html = f"""
          <div style="background:#f0f9ff; border:1px solid #bae6fd; border-radius:10px; padding:12px 8px; text-align:center;">
            <div style="font-size:11.5px; color:#075985;">ความพร้อมใช้งาน</div>
            <div style="font-size:20px; font-weight:700; color:#0369a1; margin-top:4px;">{uptime_pct:.1f}%</div>
            <div style="font-size:10.5px; color:#075985;">อัตราปกติรวม</div>
          </div>
        """

    display_findings = all_findings if max_cards is None else all_findings[:max_cards]
    issue_cards = []
    for idx, f in enumerate(display_findings, start=1):
        is_crit = f.severity == "CRITICAL"
        border_c = "#dc2626" if is_crit else "#d97706"
        sev_bg = "#fef2f2" if is_crit else "#fffbeb"
        sev_fg = "#b91c1c" if is_crit else "#b45309"
        sev_th = "วิกฤต (CRITICAL)" if is_crit else "ควรตรวจสอบ (WARNING)"
        cat_th, cat_fg, cat_bg = CATEGORY_META.get(f.category, (f.category, "#334155", "#f1f5f9"))

        target_row = ""
        if f.target_url:
            target_row = f"""
              <tr>
                <td width="115" valign="top" style="padding:3px 0; color:#475569; font-weight:700;">ลิงก์ที่มีปัญหา:</td>
                <td valign="top" style="padding:3px 0; word-break:break-all;">
                  <a href="{html.escape(f.target_url, quote=True)}" style="color:#b91c1c; text-decoration:underline;">{html.escape(f.target_url)}</a>
                </td>
              </tr>
            """

        issue_cards.append(f"""
          <div style="background:#ffffff; border:1px solid #e2e8f0; border-left:4px solid {border_c}; border-radius:10px; padding:14px 16px; margin-bottom:14px;">
            <div style="margin-bottom:8px;">
              <span style="background:{cat_bg}; color:{cat_fg}; font-size:11px; font-weight:700; padding:3px 9px; border-radius:999px;">
                {html.escape(cat_th)} • {html.escape(f.issue_type)}
              </span>
              <span style="background:{sev_bg}; color:{sev_fg}; font-size:11px; font-weight:700; padding:3px 9px; border-radius:999px; margin-left:4px;">
                {sev_th}
              </span>
              <span style="background:#f1f5f9; color:#334155; font-size:11px; font-weight:600; padding:3px 9px; border-radius:999px; margin-left:4px;">
                {html.escape(f.site_name)}
              </span>
            </div>
            <div style="font-size:14.5px; font-weight:700; color:#0f172a; margin-bottom:8px;">
              {idx}. {html.escape(f.title)}
            </div>
            <table width="100%" cellspacing="0" cellpadding="0" style="font-size:12.5px; color:#334155; line-height:1.55;">
              <tr>
                <td width="115" valign="top" style="padding:3px 0; color:#475569; font-weight:700;">คำอธิบาย:</td>
                <td valign="top" style="padding:3px 0;">{html.escape(f.explanation)}</td>
              </tr>
              <tr>
                <td width="115" valign="top" style="padding:3px 0; color:#475569; font-weight:700;">จุดที่พบ:</td>
                <td valign="top" style="padding:3px 0; color:#0f172a; font-weight:600; word-break:break-word;">{html.escape(f.location_detail)}</td>
              </tr>
              <tr>
                <td width="115" valign="top" style="padding:3px 0; color:#475569; font-weight:700;">พบที่หน้า:</td>
                <td valign="top" style="padding:3px 0; word-break:break-all;">
                  <a href="{html.escape(f.page_url, quote=True)}" style="color:#0369a1; text-decoration:underline;">{html.escape(f.page_url)}</a>
                </td>
              </tr>
              {target_row}
              <tr>
                <td width="115" valign="top" style="padding:3px 0; color:#475569; font-weight:700;">สาเหตุ:</td>
                <td valign="top" style="padding:3px 0; color:#991b1b; word-break:break-word;">{html.escape(f.root_cause)}</td>
              </tr>
            </table>
            <div style="margin-top:9px; background:#fffbeb; border:1px solid #fde68a; border-radius:8px; padding:8px 12px; font-size:12.5px; color:#78350f; line-height:1.55;">
              <strong>วิธีแก้ไข ({html.escape(f.owner)}):</strong> {html.escape(f.action_tip)}
            </div>
          </div>
        """)

    truncated_note = ""
    if max_cards is not None and len(all_findings) > max_cards:
        remain = len(all_findings) - max_cards
        truncated_note = f"""
          <div style="background:#f8fafc; border:1px dashed #94a3b8; border-radius:10px; padding:12px 16px; text-align:center; font-size:12.5px; color:#334155;">
            แสดงรายละเอียดในอีเมล {max_cards} รายการแรก (จัดหมวดความมั่นคงปลอดภัยขึ้นบนสุดแล้ว — ยังมีอีก <strong>{remain:,}</strong> รายการ สามารถดาวน์โหลดรายงานฉบับเต็ม <code>latest_report.html</code> ได้จาก GitHub Actions Artifacts)
          </div>
        """

    findings_section = (
        "".join(issue_cards) + truncated_note
        if issue_cards
        else '<div style="background:#ecfdf5; border:1px solid #a7f3d0; border-radius:12px; padding:22px; text-align:center; color:#065f46; font-weight:700; font-size:14px;">ไม่พบจุดผิดปกติ ทุกระบบพร้อมใช้งาน 100%</div>'
    )

    return f"""<!DOCTYPE html>
<html lang="th"><head><meta charset="UTF-8"><title>{html.escape(project_name)}</title></head>
<body style="margin:0; padding:20px; background:#eef5f1; font-family:Tahoma,'Segoe UI',Arial,sans-serif; color:#0f172a;">
  <div style="max-width:760px; margin:0 auto; background:#ffffff; border-radius:16px; overflow:hidden; border:1px solid #d1e7dd;">

    <div style="background:#006943; color:#ffffff; padding:22px 26px;">
      <div style="font-size:12px; opacity:0.9;">{html.escape(org_name)}</div>
      <div style="font-size:20px; font-weight:700; margin-top:4px;">{html.escape(project_name)}</div>
      <div style="font-size:12.5px; margin-top:6px; opacity:0.95;">
        รายงานผลการตรวจสอบคุณภาพเว็บไซต์อัตโนมัติ • วันที่ {html.escape(date_th)} เวลา {html.escape(time_th)}
      </div>
    </div>

    <div style="padding:22px 24px;">

      <div style="background:{banner_bg}; border:1px solid {banner_border}; border-left:5px solid {banner_border}; border-radius:10px; padding:14px 16px; margin-bottom:18px;">
        <div style="font-size:15px; font-weight:700; color:{banner_fg};">{banner_title}</div>
        <div style="font-size:12.5px; color:#334155; margin-top:4px;">{banner_sub}</div>
      </div>

      <table width="100%" cellspacing="0" cellpadding="0" style="border-collapse:collapse; margin-bottom:20px;">
        <tr>
          <td width="25%" style="padding:4px;">
            <div style="background:#f8fafc; border:1px solid #e2e8f0; border-radius:10px; padding:12px 8px; text-align:center;">
              <div style="font-size:11.5px; color:#64748b;">ตรวจทั้งหมด</div>
              <div style="font-size:20px; font-weight:700; color:#0f172a; margin-top:4px;">{total_checked:,}</div>
              <div style="font-size:10.5px; color:#64748b;">หน้าเว็บ + ไฟล์</div>
            </div>
          </td>
          <td width="25%" style="padding:4px;">
            <div style="background:#ecfdf5; border:1px solid #a7f3d0; border-radius:10px; padding:12px 8px; text-align:center;">
              <div style="font-size:11.5px; color:#065f46;">ใช้งานได้ปกติ</div>
              <div style="font-size:20px; font-weight:700; color:#059669; margin-top:4px;">{total_ok:,}</div>
              <div style="font-size:10.5px; color:#065f46;">รายการที่ผ่าน</div>
            </div>
          </td>
          <td width="25%" style="padding:4px;">
            <div style="background:#fef2f2; border:1px solid #fecaca; border-radius:10px; padding:12px 8px; text-align:center;">
              <div style="font-size:11.5px; color:#991b1b;">พบปัญหา</div>
              <div style="font-size:20px; font-weight:700; color:#dc2626; margin-top:4px;">{total_issues:,}</div>
              <div style="font-size:10.5px; color:#991b1b;">วิกฤต {crit_total} / เตือน {warn_total}</div>
            </div>
          </td>
          <td width="25%" style="padding:4px;">
            {kpi4_html}
          </td>
        </tr>
      </table>

      <div style="font-size:14.5px; font-weight:700; color:#064e3b; margin-bottom:8px;">ภาพรวมตามหมวดหมู่</div>
      {cat_grid_html}

      <div style="font-size:14.5px; font-weight:700; color:#064e3b; margin-bottom:8px;">สรุปรายเว็บไซต์ที่ตรวจสอบ ({len(site_results)} ระบบ)</div>
      <table width="100%" cellspacing="0" cellpadding="0" style="border-collapse:collapse; font-size:12.5px; margin-bottom:24px; border:1px solid #e2e8f0; border-radius:8px; overflow:hidden;">
        <thead>
          <tr style="background:#f8fafc; color:#475569;">
            <th align="left" style="padding:9px 8px; border-bottom:2px solid #cbd5e1;">พอร์ทัล</th>
            <th align="center" style="padding:9px 6px; border-bottom:2px solid #cbd5e1;">สถานะ</th>
            <th align="center" style="padding:9px 6px; border-bottom:2px solid #cbd5e1;">หน้าเว็บ</th>
            <th align="center" style="padding:9px 6px; border-bottom:2px solid #cbd5e1;">ไฟล์แนบ</th>
            <th align="center" style="padding:9px 6px; border-bottom:2px solid #cbd5e1;">SSL / เร็ว</th>
            <th align="center" style="padding:9px 6px; border-bottom:2px solid #cbd5e1;">Crit / Warn</th>
          </tr>
        </thead>
        <tbody>{''.join(site_rows)}</tbody>
      </table>

      <div style="font-size:15px; font-weight:700; color:#064e3b; margin-bottom:12px;">
        รายการที่พบปัญหาและต้องตรวจสอบ ({len(all_findings):,} รายการ)
      </div>
      {findings_section}

      <div style="margin-top:22px; padding-top:12px; border-top:1px solid #e2e8f0; font-size:11.5px; color:#64748b; text-align:center;">
        ส่งอัตโนมัติโดย {html.escape(project_name)} • {html.escape(org_name)}
      </div>
    </div>
  </div>
</body></html>"""


def build_email_plain(date_th: str, time_th: str, site_results: List[SiteResult]) -> str:
    lines = [f"DOH Anamai Watchdog — รายงานตรวจคุณภาพเว็บไซต์ ({date_th} {time_th})", ""]
    for s in site_results:
        lines.append(
            f"- {s.site_name} [{s.status}] หน้า={s.pages_ok}/{s.pages_scanned} "
            f"ไฟล์={s.files_ok}/{s.files_checked} ข้ามDemo={s.skipped_demo_items} "
            f"Crit={s.critical_count} Warn={s.warning_count}"
        )
    all_f = sorted([f for s in site_results for f in s.findings], key=finding_sort_key)
    if all_f:
        lines.append("\nรายการปัญหาที่พบ:")
        for i, f in enumerate(all_f[:50], start=1):
            lines.append(
                f"{i}. [{f.severity}][{f.site_name}][{f.issue_type}] {f.title}\n"
                f"   จุดที่พบ: {f.location_detail}\n"
                f"   พบที่หน้า: {f.page_url}\n"
                f"   สาเหตุ: {f.root_cause}"
            )
    return "\n".join(lines)


def send_gmail_report(subject: str, plain_body: str, html_body: str) -> None:
    sender = (os.environ.get("GMAIL_SENDER") or "").strip()
    app_password = (os.environ.get("GMAIL_APP_PASSWORD") or "").strip()
    receiver_raw = (os.environ.get("GMAIL_RECEIVER") or "").strip()
    if not (sender and app_password and receiver_raw):
        raise RuntimeError("ไม่พบค่า GMAIL_SENDER, GMAIL_APP_PASSWORD หรือ GMAIL_RECEIVER ใน Environment")

    receivers = [r.strip() for r in receiver_raw.split(",") if r.strip()]
    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(receivers)
    msg.attach(MIMEText(plain_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))

    with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20) as server:
        server.login(sender, app_password)
        server.sendmail(sender, receivers, msg.as_string())
    print(f"ส่งอีเมลรายงานไปยัง {', '.join(receivers)} สำเร็จ", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="DOH DQ Monitor — Full Site Watchdog")
    parser.add_argument("--sites", nargs="*", help="ระบุ site_id ที่ต้องการสแกน (ว่าง = สแกนทั้งหมดที่เปิดใช้งาน)")
    parser.add_argument("--dry-run", action="store_true", help="รันสแกนและบันทึกไฟล์รายงานโดยไม่ส่งอีเมล")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    configs = load_configs(repo_root / "config")
    sites_cfg = configs["sites"]
    global_cfg = sites_cfg.get("global") or {}

    maint_on, maint_reason = is_maintenance_active(configs["whitelist"])
    if maint_on:
        print(f"[MAINTENANCE MODE] พักการสแกนและการแจ้งเตือนชั่วคราว: {maint_reason}", flush=True)
        return

    selected_ids = set(args.sites) if args.sites else None
    targets = [
        s for s in (sites_cfg.get("sites") or [])
        if s.get("enabled", True) and (selected_ids is None or s["id"] in selected_ids)
    ]
    if not targets:
        raise SystemExit("ไม่พบ site ที่เปิดใช้งานใน config/sites.yaml")

    site_results = [
        scan_site(s, global_cfg, configs["security"], configs["whitelist"])
        for s in targets
    ]

    dt_now = now_th()
    date_th, time_th = format_thai_dt(dt_now)
    project_name = global_cfg.get("project_name", "DOH Anamai Watchdog")
    org_name = global_cfg.get("organization", "กรมอนามัย กระทรวงสาธารณสุข")

    email_html = build_email_html(project_name, org_name, date_th, time_th, site_results, max_cards=80)
    full_html = build_email_html(project_name, org_name, date_th, time_th, site_results, max_cards=None)
    plain_body = build_email_plain(date_th, time_th, site_results)

    reports_dir = repo_root / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    report_payload = {
        "generated_at": dt_now.isoformat(),
        "date_th": date_th,
        "time_th": time_th,
        "sites": [
            {
                **{k: v for k, v in asdict(s).items() if k != "findings"},
                "critical_count": s.critical_count,
                "warning_count": s.warning_count,
                "findings": [asdict(f) for f in s.findings],
            }
            for s in site_results
        ],
    }
    (reports_dir / "latest_report.json").write_text(
        json.dumps(report_payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (reports_dir / "latest_report.html").write_text(full_html, encoding="utf-8")
    print(f"บันทึกรายงานฉบับเต็มลง {reports_dir} เรียบร้อยแล้ว", flush=True)

    crit_total = sum(s.critical_count for s in site_results)
    warn_total = sum(s.warning_count for s in site_results)
    portal_cnt = len(site_results)
    if any(s.status == "SCAN_FAILED" for s in site_results) or crit_total > 0:
        subject = f"[วิกฤต {crit_total} จุด] {project_name} รายงานตรวจเว็บ {portal_cnt} พอร์ทัล ({date_th})"
    elif warn_total > 0:
        subject = f"[แจ้งเตือน {warn_total} จุด] {project_name} รายงานตรวจเว็บ {portal_cnt} พอร์ทัล ({date_th})"
    else:
        subject = f"[ปกติ 100%] {project_name} รายงานตรวจเว็บ {portal_cnt} พอร์ทัล ({date_th})"

    if args.dry_run:
        print(f"[DRY-RUN] ข้ามการส่งอีเมล | หัวข้อ: {subject}", flush=True)
    else:
        send_gmail_report(subject, plain_body, email_html)


if __name__ == "__main__":
    main()
