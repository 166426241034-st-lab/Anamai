"""DOH Data Quality Monitoring System — Phase 1 (Core Monitor & Unified Gmail Alert)."""

import argparse
import html
import io
import json
import os
import re
import smtplib
import socket
import ssl
import time
import xml.etree.ElementTree as ET
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import unquote, urljoin, urlparse

import requests
import yaml
from bs4 import BeautifulSoup
from requests.adapters import HTTPAdapter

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

DOC_EXTENSIONS = (
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".zip", ".rar", ".csv"
)
MEDIA_SKIP_EXTS = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".mp4", ".mp3", ".css", ".js"
)


def now_th() -> datetime:
    return datetime.now(TH_TZ)


def format_thai_dt(dt: datetime) -> Tuple[str, str]:
    date_th = f"{dt.day} {THAI_MONTHS[dt.month]} {dt.year + 543}"
    time_th = dt.strftime("%H:%M น.")
    return date_th, time_th


def normalize_url(url: str) -> str:
    clean = (url or "").split("#")[0].strip()
    p = urlparse(clean)
    if p.scheme in ("http", "https") and p.hostname:
        path = p.path.rstrip("/") if len(p.path) > 1 else p.path
        return p._replace(netloc=p.netloc.lower(), path=path).geturl()
    return clean


@dataclass
class Finding:
    site_id: str
    site_name: str
    category: str       # AVAILABILITY | SSL | FILE | SECURITY | CLOAKING | SELF_CHECK
    severity: str       # CRITICAL | WARNING | INFO
    title: str
    detail: str
    page_url: str
    target_url: str = ""
    action_tip: str = ""
    owner: str = "IT_INFRA"

    @property
    def dedup_key(self) -> str:
        return f"{self.site_id}|{self.category}|{self.severity}|{self.title}|{self.target_url or self.page_url}"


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
    ssl_days_left: Optional[int] = None
    avg_response_sec: Optional[float] = None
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


def create_session(user_agent: str, max_workers: int = 8) -> requests.Session:
    session = requests.Session()
    adapter = HTTPAdapter(pool_connections=max_workers * 2, pool_maxsize=max_workers * 2)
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
    for attempt in range(max_retries):
        t0 = time.monotonic()
        try:
            resp = session.get(
                url, headers=headers, timeout=timeout, allow_redirects=True, stream=stream
            )
            elapsed = time.monotonic() - t0
            if resp.status_code in retry_statuses and attempt < max_retries - 1:
                resp.close()
                time.sleep(backoff * (attempt + 1))
                continue
            return resp, elapsed, ""
        except Exception as exc:
            last_err = f"{type(exc).__name__}: {exc}"
            if attempt < max_retries - 1:
                time.sleep(backoff * (attempt + 1))
    return None, 0.0, last_err


def check_ssl_days_left(url: str) -> Optional[int]:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return None
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((parsed.hostname, 443), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=parsed.hostname) as ssock:
                cert = ssock.getpeercert()
                exp_dt = datetime.strptime(
                    cert["notAfter"], "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)
                return (exp_dt - datetime.now(timezone.utc)).days
    except Exception:
        return None


def strip_allowed_phrases(text: str, allowed_phrases: List[str]) -> str:
    cleaned = text
    for phrase in allowed_phrases:
        if phrase:
            cleaned = cleaned.replace(phrase, " ")
    return cleaned


def is_element_hidden(tag, hidden_css_regexes: List[re.Pattern]) -> bool:
    for node in [tag] + list(tag.parents):
        name = getattr(node, "name", "") or ""
        if name in ("[document]", "html", "body"):
            continue
        if name in ("head", "script", "style", "noscript", "template", "meta"):
            return True
        if node.has_attr("hidden") or (node.get("aria-hidden") or "").lower() == "true":
            return True
        style = node.get("style") or ""
        if any(rx.search(style) for rx in hidden_css_regexes):
            return True
        classes = [c.lower() for c in (node.get("class") or [])]
        if any(c in ("d-none", "hidden", "sr-only", "visually-hidden") for c in classes):
            return True
    return False


def match_keyword(text_lower: str, kw: str) -> bool:
    k = kw.lower().strip()
    if not k:
        return False
    if re.fullmatch(r"[a-z0-9 ._-]+", k):
        return bool(re.search(rf"(?<![a-z0-9]){re.escape(k)}(?![a-z0-9])", text_lower))
    return k in text_lower


def check_security_on_page(
    site: Dict[str, Any],
    page_url: str,
    soup: BeautifulSoup,
    sec_rules: Dict[str, Any],
    whitelist: Dict[str, Any],
) -> List[Finding]:
    findings: List[Finding] = []
    owner = site.get("owner_default", "IT_INFRA")
    allowed_phrases = whitelist.get("allowed_context_phrases") or []
    ignored_ext_domains = {d.lower() for d in (whitelist.get("ignored_domains_for_external_check") or [])}
    hidden_regexes = [re.compile(p, re.I) for p in (sec_rules.get("hidden_css_patterns") or [])]
    suspicious_domain_rxs = [re.compile(p, re.I) for p in (sec_rules.get("suspicious_domains_regex") or [])]
    dangerous_exts = tuple((sec_rules.get("dangerous_file_extensions") or []))

    # 1. ตรวจคำต้องห้าม (พนัน / ลามก / สแปม) ในเนื้อหาที่แสดงหน้าบ้าน vs ซ่อนหลังบ้าน
    keyword_groups = [
        ("คำต้องห้ามเว็บพนัน", sec_rules.get("gambling_keywords") or []),
        ("คำต้องห้ามลามก/อนาจาร", sec_rules.get("nsfw_keywords") or []),
        ("คำต้องห้ามสแปม/หลอกลวง", sec_rules.get("spam_keywords") or []),
    ]

    visible_soup = BeautifulSoup(str(soup), "html.parser")
    for t in visible_soup.find_all(["script", "style", "noscript", "template"]):
        t.decompose()
    visible_text = strip_allowed_phrases(visible_soup.get_text(" ", strip=True), allowed_phrases)
    visible_lower = visible_text.lower()
    raw_lower = strip_allowed_phrases(str(soup), allowed_phrases).lower()

    for label, kw_list in keyword_groups:
        vis_hits = [kw for kw in kw_list if match_keyword(visible_lower, kw)]
        if vis_hits:
            findings.append(Finding(
                site_id=site["id"], site_name=site["name"], category="SECURITY",
                severity="CRITICAL",
                title=f"พบ{label}แสดงบนหน้าเว็บ",
                detail=f"พบคำต้องห้ามบนเนื้อหาหน้าเว็บ: {', '.join(vis_hits[:6])}",
                page_url=page_url, owner=owner,
                action_tip="ตรวจสอบเนื้อหาหน้านี้อย่างเร่งด่วน หากเป็นการแทรกแซงจากผู้ไม่หวังดีให้ลบออกทันที",
            ))
        else:
            raw_hits = [kw for kw in kw_list if match_keyword(raw_lower, kw)]
            if raw_hits:
                findings.append(Finding(
                    site_id=site["id"], site_name=site["name"], category="SECURITY",
                    severity="WARNING",
                    title=f"พบ{label}ซ่อนในโค้ดหลังบ้าน",
                    detail=f"ไม่แสดงบนหน้าเว็บปกติ แต่พบในโค้ด HTML/Script: {', '.join(raw_hits[:6])}",
                    page_url=page_url, owner=owner,
                    action_tip="เปิดดู Source Code (Ctrl+U) เพื่อตรวจหาและทำความสะอาดโค้ดแฝง",
                ))

    # 2. ตรวจ Technical Error ที่หลุดมาหน้าเว็บ
    for pat in (sec_rules.get("technical_error_patterns") or []):
        if re.search(pat, visible_text, re.I):
            findings.append(Finding(
                site_id=site["id"], site_name=site["name"], category="AVAILABILITY",
                severity="WARNING",
                title="พบข้อความ Error ทางเทคนิคบนหน้าเว็บ",
                detail=f"ตรวจพบรูปแบบข้อผิดพลาดระบบตรงกับแพตเทิร์น: {pat}",
                page_url=page_url, owner=owner,
                action_tip="แจ้งผู้ดูแลระบบตรวจสอบ Log และแก้ไขโค้ดหรือฐานข้อมูลของหน้านี้",
            ))
            break

    # 3. ตรวจ Permission Lock ที่หลุดบนหน้าเว็บ
    perm = sec_rules.get("permission_lock_patterns") or {}
    for body_kw in (perm.get("body_keywords") or []):
        if body_kw.lower() in visible_lower:
            findings.append(Finding(
                site_id=site["id"], site_name=site["name"], category="AVAILABILITY",
                severity="WARNING",
                title="หน้าเว็บติดหน้าขอสิทธิ์เข้าถึง (Permission Lock)",
                detail=f"พบข้อความขอสิทธิ์: '{body_kw}'",
                page_url=page_url, owner=owner,
                action_tip="ตรวจสอบการตั้งค่าการแชร์เอกสาร/ระบบให้เป็นสาธารณะสำหรับประชาชน",
            ))
            break

    # 4. ตรวจลิงก์อันตราย / โดเมนต้องสงสัย / ลิงก์ซ่อนด้วย CSS
    base_host = (urlparse(site["base_url"]).hostname or "").lower()
    for a in soup.find_all("a", href=True):
        href = (a.get("href") or "").strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        full_href = normalize_url(urljoin(page_url, href))
        parsed = urlparse(full_href)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            continue
        host = parsed.hostname.lower()
        path_lower = parsed.path.lower()
        hidden = is_element_hidden(a, hidden_regexes)

        if any(path_lower.endswith(ext) for ext in dangerous_exts):
            findings.append(Finding(
                site_id=site["id"], site_name=site["name"], category="SECURITY",
                severity="CRITICAL",
                title="พบลิงก์ดาวน์โหลดไฟล์อันตราย",
                detail=f"ตรวจพบลิงก์ชี้ไปยังไฟล์ปฏิบัติการ/ติดตั้ง ({Path(path_lower).suffix})",
                page_url=page_url, target_url=full_href, owner=owner,
                action_tip="ลบลิงก์ไฟล์อันตรายนี้ออกจากระบบทันทีและตรวจสอบการเข้าถึงหลังบ้าน",
            ))
            continue

        if host != base_host and host not in ignored_ext_domains:
            if any(rx.search(host) for rx in suspicious_domain_rxs):
                findings.append(Finding(
                    site_id=site["id"], site_name=site["name"], category="SECURITY",
                    severity="WARNING" if hidden else "CRITICAL",
                    title="พบลิงก์ชี้ไปโดเมนต้องสงสัย/ลิงก์ย่อ" + (" (ซ่อนหลังบ้าน)" if hidden else ""),
                    detail=f"โดเมนปลายทาง '{host}' ตรงกับกฎโดเมนความเสี่ยงสูง | ข้อความลิงก์: '{a.get_text(' ', strip=True)[:60]}'",
                    page_url=page_url, target_url=full_href, owner=owner,
                    action_tip="ตรวจสอบปลายทางของลิงก์นี้ หากไม่ใช่ลิงก์ราชการให้ลบออกทันที",
                ))
            elif host in {h.lower() for h in (perm.get("url_hosts") or [])}:
                findings.append(Finding(
                    site_id=site["id"], site_name=site["name"], category="AVAILABILITY",
                    severity="WARNING",
                    title="พบลิงก์ชี้ไปยังหน้าล็อกอินภายนอก",
                    detail=f"ลิงก์ชี้ไปยัง '{host}' ซึ่งอาจทำให้ประชาชนเปิดดูข้อมูลไม่ได้",
                    page_url=page_url, target_url=full_href, owner=owner,
                    action_tip="เปลี่ยนเป็นลิงก์สาธารณะหรืออัปโหลดเอกสารขึ้นเว็บไซต์หน่วยงานโดยตรง",
                ))

    return findings


def check_file_integrity(
    session: requests.Session,
    site: Dict[str, Any],
    file_url: str,
    source_page_url: str,
    global_cfg: Dict[str, Any],
    sec_rules: Dict[str, Any],
) -> Tuple[bool, Optional[Finding]]:
    owner = site.get("owner_default", "IT_INFRA")
    timeout = int(global_cfg.get("request_timeout_sec", 15))
    max_retries = int(global_cfg.get("max_retries", 3))
    backoff = float(global_cfg.get("retry_backoff_sec", 2))
    oversized_mb = float(global_cfg.get("oversized_file_mb", 50.0))

    resp, _, err = request_with_retry(
        session, file_url, timeout, max_retries, backoff,
        headers={"Referer": source_page_url}, stream=True,
    )
    if resp is None:
        return False, Finding(
            site_id=site["id"], site_name=site["name"], category="FILE",
            severity="CRITICAL", title="เชื่อมต่อไฟล์ดาวน์โหลดไม่ได้",
            detail=f"ไม่สามารถดึงไฟล์ได้ ({err[:140]})",
            page_url=source_page_url, target_url=file_url, owner=owner,
            action_tip="เปิดหน้าต้นทางเพื่อตรวจสอบลิงก์ไฟล์และอัปโหลดใหม่หากไฟล์เสีย",
        )

    try:
        if resp.status_code >= 400:
            return False, Finding(
                site_id=site["id"], site_name=site["name"], category="FILE",
                severity="CRITICAL", title=f"ไฟล์ดาวน์โหลดเสีย (HTTP {resp.status_code})",
                detail=f"เซิร์ฟเวอร์ตอบกลับรหัส {resp.status_code} เมื่อพยายามดาวน์โหลดไฟล์",
                page_url=source_page_url, target_url=file_url, owner=owner,
                action_tip="ตรวจสอบว่าไฟล์ถูกลบหรือย้ายที่อยู่หรือไม่ แล้วอัปเดตลิงก์ในระบบหลังบ้าน",
            )

        final_host = (urlparse(resp.url).hostname or "").lower()
        perm_hosts = {h.lower() for h in ((sec_rules.get("permission_lock_patterns") or {}).get("url_hosts") or [])}
        if final_host in perm_hosts:
            return False, Finding(
                site_id=site["id"], site_name=site["name"], category="FILE",
                severity="WARNING", title="ลิงก์ไฟล์ติดหน้าล็อกอินขอสิทธิ์",
                detail=f"ลิงก์ถูกส่งต่อไปยังหน้ายืนยันตัวตน ({final_host})",
                page_url=source_page_url, target_url=file_url, owner=owner,
                action_tip="ตั้งค่าสิทธิ์แชร์ไฟล์เป็น 'ทุกคนที่มีลิงก์สามารถดูได้'",
            )

        cl = resp.headers.get("Content-Length")
        declared_bytes = int(cl) if (cl and cl.isdigit()) else None
        if declared_bytes == 0:
            return False, Finding(
                site_id=site["id"], site_name=site["name"], category="FILE",
                severity="CRITICAL", title="ไฟล์เอกสารว่างเปล่า (0 ไบต์)",
                detail="ขนาดไฟล์เป็น 0 ไบต์ ไม่มีเนื้อหาเอกสาร",
                page_url=source_page_url, target_url=file_url, owner=owner,
                action_tip="อัปโหลดไฟล์เอกสารฉบับสมบูรณ์แทนไฟล์เดิม",
            )

        if declared_bytes and declared_bytes > oversized_mb * 1024 * 1024:
            size_mb = declared_bytes / (1024 * 1024)
            return True, Finding(
                site_id=site["id"], site_name=site["name"], category="FILE",
                severity="WARNING", title=f"ไฟล์ขนาดใหญ่เกินเกณฑ์ ({size_mb:.1f} MB)",
                detail=f"ขนาดไฟล์เกินเกณฑ์มาตรฐาน {oversized_mb:.0f} MB อาจทำให้ประชาชนโหลดช้า",
                page_url=source_page_url, target_url=file_url, owner=owner,
                action_tip="บีบอัดขนาดไฟล์ PDF/เอกสารก่อนเผยแพร่บนเว็บไซต์",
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
                site_id=site["id"], site_name=site["name"], category="FILE",
                severity="CRITICAL", title="ไฟล์เอกสารว่างเปล่า (ไม่ได้รับข้อมูล)",
                detail="ดาวน์โหลดไฟล์ไม่ได้รับข้อมูลกลับมา",
                page_url=source_page_url, target_url=file_url, owner=owner,
                action_tip="ตรวจสอบไฟล์ต้นทางและอัปโหลดใหม่",
            )

        head = bytes(buf[:512]).lstrip().lower()
        if is_pdf:
            if b"%pdf" not in head[:1024]:
                return False, Finding(
                    site_id=site["id"], site_name=site["name"], category="FILE",
                    severity="CRITICAL", title="ไฟล์ PDF เสียหาย (ไม่ใช่โครงสร้าง PDF จริง)",
                    detail="ส่วนหัวไฟล์ไม่ใช่ %PDF (อาจถูกแทนที่ด้วยหน้า Error HTML)",
                    page_url=source_page_url, target_url=file_url, owner=owner,
                    action_tip="เปิดทดสอบไฟล์ต้นฉบับแล้วอัปโหลดไฟล์ PDF ที่สมบูรณ์ขึ้นเว็บใหม่",
                )
            if HAS_PYPDF and len(buf) < 10 * 1024 * 1024:
                try:
                    reader = PdfReader(io.BytesIO(bytes(buf)), strict=False)
                    if not reader.is_encrypted and len(reader.pages) < 1:
                        return False, Finding(
                            site_id=site["id"], site_name=site["name"], category="FILE",
                            severity="CRITICAL", title="ไฟล์ PDF ไม่มีหน้าเอกสาร (0 หน้า)",
                            detail="เปิดโครงสร้างไฟล์ได้แต่ไม่พบหน้าเอกสารภายใน",
                            page_url=source_page_url, target_url=file_url, owner=owner,
                            action_tip="บันทึกไฟล์ PDF ใหม่จากต้นฉบับแล้วอัปโหลดแทน",
                        )
                except Exception as exc:
                    return False, Finding(
                        site_id=site["id"], site_name=site["name"], category="FILE",
                        severity="CRITICAL", title="ไฟล์ PDF เสียหายเปิดอ่านไม่ได้",
                        detail=f"pypdf ไม่สามารถอ่านโครงสร้างไฟล์ได้ ({str(exc)[:100]})",
                        page_url=source_page_url, target_url=file_url, owner=owner,
                        action_tip="ส่งออกเอกสารเป็น PDF ใหม่แล้วอัปโหลดแทน",
                    )

        if path_lower.endswith((".docx", ".xlsx", ".pptx", ".zip")) and not bytes(buf[:4]).startswith(b"PK"):
            return False, Finding(
                site_id=site["id"], site_name=site["name"], category="FILE",
                severity="CRITICAL", title=f"ไฟล์ {Path(path_lower).suffix.upper()} เสียหาย",
                detail="โครงสร้างหัวไฟล์ไม่ถูกต้อง (ไม่ใช่ไฟล์บีบอัดมาตรฐาน PK)",
                page_url=source_page_url, target_url=file_url, owner=owner,
                action_tip="ตรวจสอบไฟล์ต้นฉบับแล้วอัปโหลดขึ้นเว็บใหม่",
            )

        return True, None
    finally:
        resp.close()


def check_cloaking(
    site: Dict[str, Any],
    global_cfg: Dict[str, Any],
    sec_rules: Dict[str, Any],
    whitelist: Dict[str, Any],
) -> List[Finding]:
    findings: List[Finding] = []
    base_url = site["base_url"]
    base_host = (urlparse(base_url).hostname or "").lower()
    timeout = int(global_cfg.get("request_timeout_sec", 15))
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
            resp = requests.get(base_url, headers=headers, timeout=timeout, allow_redirects=True)
            final_host = (urlparse(resp.url).hostname or "").lower()
            if final_host and not (final_host == base_host or final_host.endswith("." + base_host)):
                findings.append(Finding(
                    site_id=site["id"], site_name=site["name"], category="CLOAKING",
                    severity="CRITICAL",
                    title=f"ตรวจพบการ Redirect ผิดปกติเมื่อเข้าผ่าน {probe_name}",
                    detail=f"ปลายทางถูกดีดออกนอกโดเมนไปยัง: {resp.url}",
                    page_url=base_url, target_url=resp.url, owner=site.get("owner_default", "IT_INFRA"),
                    action_tip="ตรวจสอบไฟล์ .htaccess, nginx config หรือสคริปต์แฝงที่ดัก User-Agent/Referer ด่วน",
                ))
                continue

            cleaned_lower = strip_allowed_phrases(resp.text, allowed_phrases).lower()
            hits = [kw for kw in gambling_kws if match_keyword(cleaned_lower, kw)]
            if hits:
                findings.append(Finding(
                    site_id=site["id"], site_name=site["name"], category="CLOAKING",
                    severity="CRITICAL",
                    title=f"สงสัย Cloaking เว็บพนันเมื่อเข้าผ่าน {probe_name}",
                    detail=f"พบคำต้องห้ามเว็บพนันในผลตอบกลับของ {probe_name}: {', '.join(hits[:6])}",
                    page_url=base_url, owner=site.get("owner_default", "IT_INFRA"),
                    action_tip="ตรวจสอบเซิร์ฟเวอร์และโค้ด PHP/CMS ว่ามีการแฝงสคริปต์แสดงหน้าพนันเฉพาะบอท Google หรือไม่",
                ))
        except Exception:
            pass
    return findings


def check_sitemap(
    session: requests.Session,
    site: Dict[str, Any],
    timeout: int,
    sec_rules: Dict[str, Any],
) -> List[Finding]:
    findings: List[Finding] = []
    parsed = urlparse(site["base_url"])
    sitemap_url = f"{parsed.scheme}://{parsed.netloc}/sitemap.xml"
    base_host = (parsed.hostname or "").lower()
    gambling_kws = sec_rules.get("gambling_keywords") or []

    try:
        resp = session.get(sitemap_url, timeout=timeout, allow_redirects=True)
        if resp.status_code == 200 and "<loc>" in resp.text.lower():
            root = ET.fromstring(resp.text[:1024 * 1024].encode("utf-8", errors="ignore"))
            bad_urls = []
            for el in root.iter():
                if el.tag.lower().endswith("loc") and el.text:
                    u = el.text.strip()
                    u_host = (urlparse(u).hostname or "").lower()
                    if u_host and u_host != base_host and not u_host.endswith("." + base_host):
                        if any(match_keyword(unquote(u).lower(), kw) for kw in gambling_kws):
                            bad_urls.append(u)
            if bad_urls:
                findings.append(Finding(
                    site_id=site["id"], site_name=site["name"], category="SECURITY",
                    severity="WARNING",
                    title="พบลิงก์ต้องสงสัยแทรกในไฟล์ sitemap.xml",
                    detail=f"พบลิงก์ภายนอกต้องสงสัย {len(bad_urls)} รายการ ตัวอย่าง: {bad_urls[0]}",
                    page_url=sitemap_url, target_url=bad_urls[0], owner=site.get("owner_default", "IT_INFRA"),
                    action_tip="แจ้งฝ่ายไอทีตรวจสอบและสร้างไฟล์ sitemap.xml ใหม่",
                ))
    except Exception:
        pass
    return findings


def scan_site(
    site: Dict[str, Any],
    global_cfg: Dict[str, Any],
    sec_rules: Dict[str, Any],
    whitelist: Dict[str, Any],
) -> SiteResult:
    result = SiteResult(site_id=site["id"], site_name=site["name"], base_url=site["base_url"])
    crawl_cfg = site.get("crawl") or {}
    max_pages = int(crawl_cfg.get("max_pages", 100))
    max_depth = int(crawl_cfg.get("max_depth", 3))
    max_workers = int(global_cfg.get("max_workers", 8))
    timeout = int(global_cfg.get("request_timeout_sec", 15))
    max_retries = int(global_cfg.get("max_retries", 3))
    backoff = float(global_cfg.get("retry_backoff_sec", 2))
    slow_sec = float(global_cfg.get("slow_page_threshold_sec", 8.0))
    owner = site.get("owner_default", "IT_INFRA")

    desktop_ua = (global_cfg.get("user_agents") or {}).get("desktop", "DOH-DQ-Monitor/1.0")
    session = create_session(desktop_ua, max_workers=max_workers)
    ignored_urls = {normalize_url(u) for u in (whitelist.get("ignored_urls") or [])}

    # 1. ตรวจ SSL
    if crawl_cfg.get("check_ssl", True):
        days_left = check_ssl_days_left(site["base_url"])
        result.ssl_days_left = days_left
        warn_days = int(sec_rules.get("ssl_warning_days", 30))
        if days_left is not None and days_left <= warn_days:
            result.findings.append(Finding(
                site_id=site["id"], site_name=site["name"], category="SSL",
                severity="CRITICAL" if days_left <= 7 else "WARNING",
                title=f"ใบรับรอง SSL ใกล้หมดอายุ (เหลือ {days_left} วัน)",
                detail=f"ใบรับรอง HTTPS ของ {site['base_url']} จะหมดอายุในอีก {days_left} วัน",
                page_url=site["base_url"], owner="IT_INFRA",
                action_tip="แจ้งทีมโครงสร้างพื้นฐานต่ออายุใบรับรอง SSL ก่อนวันหมดอายุ",
            ))

    # 2. กวาดหน้าเว็บแบบ BFS ตาม max_depth และ max_pages
    base_norm = normalize_url(site["base_url"])
    base_host = (urlparse(base_norm).hostname or "").lower()
    queue = deque([(base_norm, 0, "")])
    visited: Set[str] = {base_norm}
    discovered_files: Dict[str, str] = {}   # file_url -> source_page_url
    response_times: List[float] = []
    landing_text = ""

    print(f"[{site['id']}] เริ่มสแกน {site['base_url']} (สูงสุด {max_pages} หน้า, ลึก {max_depth})", flush=True)

    while queue and result.pages_scanned < max_pages:
        url, depth, parent_url = queue.popleft()
        if url in ignored_urls:
            continue

        resp, elapsed, err = request_with_retry(
            session, url, timeout, max_retries, backoff,
            headers={"Referer": parent_url} if parent_url else None,
        )
        result.pages_scanned += 1

        if resp is None:
            result.findings.append(Finding(
                site_id=site["id"], site_name=site["name"], category="AVAILABILITY",
                severity="CRITICAL", title="ไม่สามารถเชื่อมต่อหน้าเว็บได้",
                detail=f"เชื่อมต่อล้มเหลวหลังลองซ้ำ {max_retries} ครั้ง ({err[:140]})",
                page_url=url, owner=owner,
                action_tip="ตรวจสอบสถานะเซิร์ฟเวอร์ ไฟร์วอลล์ หรือเส้นทางเครือข่ายของหน้านี้",
            ))
            continue

        response_times.append(elapsed)
        if resp.status_code >= 400:
            result.findings.append(Finding(
                site_id=site["id"], site_name=site["name"], category="AVAILABILITY",
                severity="CRITICAL" if url == base_norm or resp.status_code >= 500 else "WARNING",
                title=f"ลิงก์หน้าเว็บเสีย (HTTP {resp.status_code})",
                detail=f"เปิดหน้าเว็บไม่สำเร็จ (รหัส {resp.status_code}) พบจากหน้า: {parent_url or 'หน้าแรก'}",
                page_url=parent_url or url, target_url=url, owner=owner,
                action_tip="ตรวจสอบและแก้ไขลิงก์ที่ชี้มายังหน้านี้ในระบบหลังบ้าน",
            ))
            continue

        result.pages_ok += 1
        if elapsed > slow_sec:
            result.findings.append(Finding(
                site_id=site["id"], site_name=site["name"], category="AVAILABILITY",
                severity="WARNING", title=f"หน้าเว็บโหลดช้า ({elapsed:.1f} วินาที)",
                detail=f"ใช้เวลาตอบสนองเกินเกณฑ์ {slow_sec:.1f} วินาที",
                page_url=url, owner=owner,
                action_tip="ตรวจสอบประสิทธิภาพเซิร์ฟเวอร์หรือขนาดภาพ/คิวรีฐานข้อมูลในหน้านี้",
            ))

        ctype = (resp.headers.get("Content-Type") or "").lower()
        if ctype and "html" not in ctype and "xhtml" not in ctype:
            continue

        resp.encoding = resp.encoding or resp.apparent_encoding or "utf-8"
        soup = BeautifulSoup(resp.text, "html.parser")
        if url == base_norm:
            landing_text = soup.get_text(" ", strip=True)

        # ตรวจความปลอดภัยและ Error บนหน้า
        result.findings.extend(check_security_on_page(site, url, soup, sec_rules, whitelist))

        # เก็บลิงก์หน้าย่อยและไฟล์ดาวน์โหลด
        for a in soup.find_all("a", href=True):
            raw_href = (a.get("href") or "").strip()
            if not raw_href or raw_href.startswith(("#", "javascript:", "mailto:", "tel:")):
                continue
            full_href = normalize_url(urljoin(resp.url, raw_href))
            parsed = urlparse(full_href)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                continue
            path_l = parsed.path.lower()

            if any(path_l.endswith(ext) for ext in DOC_EXTENSIONS) or a.has_attr("download"):
                if full_href not in discovered_files and len(discovered_files) < 120:
                    discovered_files[full_href] = url
                continue

            if any(path_l.endswith(ext) for ext in MEDIA_SKIP_EXTS):
                continue

            if parsed.hostname.lower() == base_host and depth < max_depth and full_href not in visited:
                visited.add(full_href)
                queue.append((full_href, depth + 1, url))

    # 3. ตรวจเมนูบังคับ (mandatory_links_text) บนหน้าแรก
    if landing_text:
        missing_menus = [m for m in (site.get("mandatory_links_text") or []) if m.lower() not in landing_text.lower()]
        if missing_menus:
            result.findings.append(Finding(
                site_id=site["id"], site_name=site["name"], category="AVAILABILITY",
                severity="WARNING",
                title=f"ไม่พบเมนูสำคัญบนหน้าแรก ({len(missing_menus)} รายการ)",
                detail=f"เมนูที่หายไปหรือเปลี่ยนชื่อ: {', '.join(missing_menus)}",
                page_url=base_norm, owner=owner,
                action_tip="ตรวจสอบแถบเมนูหน้าแรก หากมีการเปลี่ยนชื่อเมนูให้อัปเดตใน config/sites.yaml",
            ))

    # 4. ตรวจไฟล์เอกสารแบบ Parallel
    if crawl_cfg.get("check_files", True) and discovered_files:
        print(f"[{site['id']}] กำลังตรวจไฟล์เอกสาร {len(discovered_files)} ไฟล์ ...", flush=True)
        with ThreadPoolExecutor(max_workers=min(4, max_workers)) as ex:
            futs = {
                ex.submit(check_file_integrity, session, site, fu, src_u, global_cfg, sec_rules): fu
                for fu, src_u in discovered_files.items()
            }
            for fut in as_completed(futs):
                ok_file, f_issue = fut.result()
                result.files_checked += 1
                if ok_file:
                    result.files_ok += 1
                if f_issue:
                    result.findings.append(f_issue)

    # 5. ตรวจ Sitemap & Cloaking
    if crawl_cfg.get("check_sitemap", False):
        result.findings.extend(check_sitemap(session, site, timeout, sec_rules))
    if crawl_cfg.get("check_cloaking", False):
        result.findings.extend(check_cloaking(site, global_cfg, sec_rules, whitelist))

    # 6. Self-Check (กัน False Pass กรณีเว็บล่มหรือโดนบล็อกจนกวาดได้น้อยผิดปกติ)
    min_pages = int(site.get("min_expected_pages", 1))
    if result.pages_ok < min_pages:
        result.status = "SCAN_FAILED"
        result.findings.insert(0, Finding(
            site_id=site["id"], site_name=site["name"], category="SELF_CHECK",
            severity="CRITICAL",
            title=f"SCAN_FAILED: กวาดหน้าสำเร็จต่ำกว่าเกณฑ์ ({result.pages_ok}/{min_pages} หน้า)",
            detail="เว็บไซต์อาจล่ม ปิดปรับปรุง หรือบล็อกการเข้าถึงจากบอทตรวจสอบ",
            page_url=base_norm, owner="IT_INFRA",
            action_tip="ตรวจสอบการเข้าถึงหน้าเว็บจริงและตรวจ Log ของ GitHub Actions",
        ))

    # ลบรายการซ้ำและเรียงตามความรุนแรง
    deduped: Dict[str, Finding] = {}
    for f in result.findings:
        deduped.setdefault(f.dedup_key, f)
    result.findings = sorted(deduped.values(), key=lambda x: (SEVERITY_ORDER.get(x.severity, 9), x.category))

    if response_times:
        result.avg_response_sec = sum(response_times) / len(response_times)
    if result.status != "SCAN_FAILED":
        if result.critical_count > 0:
            result.status = "CRITICAL"
        elif result.warning_count > 0:
            result.status = "WARNING"
        else:
            result.status = "PASS"

    session.close()
    print(
        f"[{site['id']}] เสร็จสิ้น: สถานะ={result.status} | หน้า={result.pages_ok}/{result.pages_scanned} "
        f"| ไฟล์={result.files_ok}/{result.files_checked} | CRITICAL={result.critical_count} WARNING={result.warning_count}",
        flush=True,
    )
    return result


def build_email_html(
    project_name: str,
    org_name: str,
    date_th: str,
    time_th: str,
    site_results: List[SiteResult],
) -> str:
    all_findings = [f for s in site_results for f in s.findings]
    all_findings.sort(key=lambda x: (SEVERITY_ORDER.get(x.severity, 9), x.site_id))
    crit_total = sum(s.critical_count for s in site_results)
    warn_total = sum(s.warning_count for s in site_results)
    scan_failed = any(s.status == "SCAN_FAILED" for s in site_results)

    if scan_failed or crit_total > 0:
        badge_bg, badge_fg, badge_text = "#fef2f2", "#b91c1c", f"CRITICAL • พบปัญหาวิกฤต {crit_total} รายการ"
    elif warn_total > 0:
        badge_bg, badge_fg, badge_text = "#fffbeb", "#b45309", f"WARNING • พบข้อควรระวัง {warn_total} รายการ"
    else:
        badge_bg, badge_fg, badge_text = "#ecfdf5", "#065f46", "PASS • ทุกระบบพร้อมใช้งานปกติ"

    status_styles = {
        "PASS": ("#ecfdf5", "#065f46"),
        "WARNING": ("#fffbeb", "#b45309"),
        "CRITICAL": ("#fef2f2", "#b91c1c"),
        "SCAN_FAILED": ("#450a0a", "#ffffff"),
    }

    site_rows = []
    for s in site_results:
        bg, fg = status_styles.get(s.status, ("#f1f5f9", "#334155"))
        ssl_txt = f"{s.ssl_days_left} วัน" if s.ssl_days_left is not None else "-"
        spd_txt = f"{s.avg_response_sec:.2f}s" if s.avg_response_sec is not None else "-"
        site_rows.append(f"""
          <tr>
            <td style="padding:10px; border-bottom:1px solid #e2e8f0;">
              <strong>{html.escape(s.site_name)}</strong><br/>
              <span style="font-size:11px; color:#64748b;">{html.escape(s.base_url)}</span>
            </td>
            <td align="center" style="padding:10px; border-bottom:1px solid #e2e8f0;">
              <span style="background:{bg}; color:{fg}; font-size:11px; font-weight:700; padding:3px 9px; border-radius:999px;">{s.status}</span>
            </td>
            <td align="center" style="padding:10px; border-bottom:1px solid #e2e8f0;">{s.pages_ok}/{s.pages_scanned}</td>
            <td align="center" style="padding:10px; border-bottom:1px solid #e2e8f0;">{s.files_ok}/{s.files_checked}</td>
            <td align="center" style="padding:10px; border-bottom:1px solid #e2e8f0;">{ssl_txt}<br/><span style="font-size:11px; color:#64748b;">{spd_txt}</span></td>
            <td align="center" style="padding:10px; border-bottom:1px solid #e2e8f0;">
              <strong style="color:#dc2626;">{s.critical_count}</strong> / <strong style="color:#d97706;">{s.warning_count}</strong>
            </td>
          </tr>
        """)

    issue_cards = []
    for idx, f in enumerate(all_findings[:50], start=1):
        is_crit = f.severity == "CRITICAL"
        border_c = "#e11d48" if is_crit else "#d97706"
        tag_bg = "#fef2f2" if is_crit else "#fffbeb"
        tag_fg = "#be123c" if is_crit else "#b45309"
        target_html = (
            f'<div><strong>ลิงก์ปลายทาง:</strong> <a href="{html.escape(f.target_url, quote=True)}" style="color:#0369a1;">{html.escape(f.target_url)}</a></div>'
            if f.target_url else ""
        )
        issue_cards.append(f"""
          <div style="background:#ffffff; border:1px solid #e2e8f0; border-left:4px solid {border_c}; border-radius:10px; padding:14px; margin-bottom:12px;">
            <div style="margin-bottom:6px;">
              <span style="background:{tag_bg}; color:{tag_fg}; font-size:11px; font-weight:700; padding:2px 9px; border-radius:999px;">{f.severity}</span>
              <span style="background:#f1f5f9; color:#334155; font-size:11px; font-weight:600; padding:2px 9px; border-radius:999px; margin-left:4px;">{html.escape(f.category)}</span>
              <span style="background:#ecfdf5; color:#065f46; font-size:11px; font-weight:600; padding:2px 9px; border-radius:999px; margin-left:4px;">{html.escape(f.site_id)}</span>
            </div>
            <div style="font-size:14.5px; font-weight:700; color:#0f172a; margin-bottom:6px;">{idx}. {html.escape(f.title)}</div>
            <div style="font-size:12.5px; color:#334155; line-height:1.55;">
              <div><strong>รายละเอียด:</strong> {html.escape(f.detail)}</div>
              <div><strong>หน้าที่พบ:</strong> <a href="{html.escape(f.page_url, quote=True)}" style="color:#0369a1;">{html.escape(f.page_url)}</a></div>
              {target_html}
              <div style="margin-top:6px; background:#fffbeb; border-radius:6px; padding:6px 10px; color:#78350f;">
                <strong>แนวทางแก้ไข ({html.escape(f.owner)}):</strong> {html.escape(f.action_tip)}
              </div>
            </div>
          </div>
        """)

    findings_section = (
        "".join(issue_cards)
        if issue_cards
        else '<div style="background:#ecfdf5; border:1px solid #a7f3d0; border-radius:12px; padding:20px; text-align:center; color:#065f46; font-weight:700;">ไม่พบจุดผิดปกติ ทุกระบบพร้อมใช้งาน 100%</div>'
    )

    return f"""<!DOCTYPE html>
<html lang="th"><head><meta charset="UTF-8"></head>
<body style="margin:0; padding:20px; background:#f2f8f5; font-family:Tahoma,'Segoe UI',Arial,sans-serif; color:#0f172a;">
  <div style="max-width:720px; margin:0 auto; background:#ffffff; border-radius:18px; overflow:hidden; border:1px solid #d4e9de;">
    <div style="background:#007a4d; color:#ffffff; padding:20px 24px;">
      <div style="font-size:12px; opacity:0.9;">{html.escape(org_name)}</div>
      <div style="font-size:20px; font-weight:700; margin-top:4px;">{html.escape(project_name)} (Phase 1)</div>
      <div style="font-size:12.5px; margin-top:6px;">รอบตรวจ: {html.escape(date_th)} เวลา {html.escape(time_th)}</div>
    </div>
    <div style="padding:20px 24px;">
      <div style="margin-bottom:16px;">
        <span style="background:{badge_bg}; color:{badge_fg}; font-size:13px; font-weight:700; padding:6px 14px; border-radius:999px;">{badge_text}</span>
      </div>
      <table width="100%" cellspacing="0" cellpadding="0" style="border-collapse:collapse; font-size:12.5px; margin-bottom:22px;">
        <thead>
          <tr style="background:#f8fafc; color:#475569;">
            <th align="left" style="padding:9px; border-bottom:2px solid #cbd5e1;">พอร์ทัล</th>
            <th align="center" style="padding:9px; border-bottom:2px solid #cbd5e1;">สถานะ</th>
            <th align="center" style="padding:9px; border-bottom:2px solid #cbd5e1;">หน้าเว็บ</th>
            <th align="center" style="padding:9px; border-bottom:2px solid #cbd5e1;">ไฟล์เอกสาร</th>
            <th align="center" style="padding:9px; border-bottom:2px solid #cbd5e1;">SSL / เร็ว</th>
            <th align="center" style="padding:9px; border-bottom:2px solid #cbd5e1;">Crit / Warn</th>
          </tr>
        </thead>
        <tbody>{''.join(site_rows)}</tbody>
      </table>
      <div style="font-size:15px; font-weight:700; color:#064e3b; margin-bottom:12px;">
        รายการที่ต้องตรวจสอบ ({len(all_findings)} รายการ)
      </div>
      {findings_section}
    </div>
  </div>
</body></html>"""


def build_email_plain(date_th: str, time_th: str, site_results: List[SiteResult]) -> str:
    lines = [f"DOH Data Quality Monitoring (Phase 1) — {date_th} {time_th}", ""]
    for s in site_results:
        lines.append(
            f"- {s.site_name} [{s.status}] หน้า={s.pages_ok}/{s.pages_scanned} "
            f"ไฟล์={s.files_ok}/{s.files_checked} Crit={s.critical_count} Warn={s.warning_count}"
        )
    all_f = [f for s in site_results for f in s.findings]
    if all_f:
        lines.append("\nรายการปัญหาที่พบ:")
        for i, f in enumerate(all_f[:50], start=1):
            lines.append(f"{i}. [{f.severity}][{f.site_id}] {f.title} -> {f.target_url or f.page_url}")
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
    parser = argparse.ArgumentParser(description="DOH DQ Monitor — Phase 1")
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
        raise SystemExit("ไม่พบ site ที่ตรงเงื่อนไขใน config/sites.yaml")

    site_results = [
        scan_site(s, global_cfg, configs["security"], configs["whitelist"])
        for s in targets
    ]

    dt_now = now_th()
    date_th, time_th = format_thai_dt(dt_now)
    project_name = global_cfg.get("project_name", "DOH Data Quality Monitoring System")
    org_name = global_cfg.get("organization", "กรมอนามัย กระทรวงสาธารณสุข")

    html_body = build_email_html(project_name, org_name, date_th, time_th, site_results)
    plain_body = build_email_plain(date_th, time_th, site_results)

    # บันทึกรายงานสำหรับ GitHub Actions Artifacts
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
    (reports_dir / "latest_report.html").write_text(html_body, encoding="utf-8")
    print(f"บันทึกรายงานลง {reports_dir} เรียบร้อยแล้ว", flush=True)

    crit_total = sum(s.critical_count for s in site_results)
    warn_total = sum(s.warning_count for s in site_results)
    if any(s.status == "SCAN_FAILED" for s in site_results) or crit_total > 0:
        subject = f"[CRITICAL: {crit_total} จุด] DOH Monitor รายงานตรวจเว็บ 3 พอร์ทัล ({date_th})"
    elif warn_total > 0:
        subject = f"[WARNING: {warn_total} จุด] DOH Monitor รายงานตรวจเว็บ 3 พอร์ทัล ({date_th})"
    else:
        subject = f"[PASS 100%] DOH Monitor รายงานตรวจเว็บ 3 พอร์ทัล ({date_th})"

    if args.dry_run:
        print(f"[DRY-RUN] ข้ามการส่งอีเมล | หัวข้อ: {subject}", flush=True)
    else:
        send_gmail_report(subject, plain_body, html_body)


if __name__ == "__main__":
    main()
