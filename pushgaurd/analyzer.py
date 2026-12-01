"""
Shared security analysis, feature extraction, and ML inference utilities
for the Phishing Email Detection System.

All URL and email inspections are strictly static and offline; untrusted
URLs are never fetched, resolved, or executed.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

URL_SHORTENERS = frozenset({
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "tiny.cc",
    "rebrand.ly",
    "lnkd.in",
    "surl.li",
    "short.io",
    "t.ly",
    "v.gd",
})

SUSPICIOUS_TLDS = frozenset({
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".xyz",
    ".top",
    ".click",
    ".work",
    ".zip",
    ".mov",
    ".icu",
    ".buzz",
    ".rest",
    ".support",
    ".cfd",
    ".sbs",
    ".pw",
})

IMPERSONATION_BRANDS = (
    "paypal",
    "microsoft",
    "office365",
    "outlook",
    "apple",
    "icloud",
    "google",
    "gmail",
    "amazon",
    "netflix",
    "chase",
    "bankofamerica",
    "wellsfargo",
    "citibank",
    "hsbc",
    "barclays",
    "dhl",
    "fedex",
    "ups",
    "usps",
    "irs",
    "coinbase",
    "binance",
    "metamask",
    "dropbox",
    "adobe",
    "linkedin",
    "instagram",
    "facebook",
)

OFFICIAL_DOMAINS = frozenset({
    "paypal.com",
    "microsoft.com",
    "office.com",
    "outlook.com",
    "live.com",
    "apple.com",
    "icloud.com",
    "google.com",
    "gmail.com",
    "amazon.com",
    "netflix.com",
    "chase.com",
    "bankofamerica.com",
    "wellsfargo.com",
    "citi.com",
    "hsbc.com",
    "barclays.co.uk",
    "dhl.com",
    "fedex.com",
    "ups.com",
    "usps.com",
    "irs.gov",
    "coinbase.com",
    "binance.com",
    "metamask.io",
    "dropbox.com",
    "adobe.com",
    "linkedin.com",
    "instagram.com",
    "facebook.com",
})

SUSPICIOUS_URL_TERMS = (
    "login",
    "signin",
    "verify",
    "verification",
    "secure",
    "security",
    "update",
    "confirm",
    "account",
    "wallet",
    "password",
    "credential",
    "suspend",
    "unlock",
    "billing",
    "invoice",
    "webscr",
    "auth",
)

SUSPICIOUS_KEYWORDS: dict[str, list[str]] = {
    "Urgency & Pressure": [
        "urgent",
        "immediately",
        "action required",
        "within 24 hours",
        "within 48 hours",
        "final warning",
        "expires today",
        "act now",
        "limited time",
        "deadline",
        "asap",
    ],
    "Account Threat": [
        "suspended",
        "locked",
        "restricted",
        "deactivated",
        "terminated",
        "unauthorized access",
        "unusual activity",
        "security alert",
        "compromised",
        "blocked",
    ],
    "Credential Harvesting": [
        "verify your account",
        "confirm your identity",
        "update your password",
        "reset your password",
        "login credentials",
        "verify your email",
        "validate your account",
        "re-enter your password",
        "ssn",
        "social security",
        "pin code",
    ],
    "Financial & Reward Lures": [
        "wire transfer",
        "bank account",
        "credit card",
        "refund",
        "claim your prize",
        "you have won",
        "lottery",
        "inheritance",
        "gift card",
        "bitcoin",
        "crypto wallet",
        "overdue invoice",
        "payment failed",
        "tax refund",
    ],
    "Deceptive Call-to-Action": [
        "click here",
        "click below",
        "click the link",
        "download attachment",
        "open attachment",
        "verify now",
        "update now",
        "sign in now",
    ],
}

_HTTP_URL_RE = re.compile(r"https?://[^\s<>\"'\]\)]+", re.IGNORECASE)
_BARE_WWW_RE = re.compile(r"(?<![/@\w])www\.[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:/[^\s<>\"'\]\)]*)?", re.IGNORECASE)
_SHORTENER_BARE_RE = re.compile(
    r"(?<![/@\w])(?:" + "|".join(re.escape(s) for s in sorted(URL_SHORTENERS)) + r")/[^\s<>\"'\]\)]+",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def is_valid_email_format(email: str) -> bool:
    """Validate basic email address syntax without performing DNS checks."""
    return bool(email and _EMAIL_RE.match(email.strip()))


def clean_text(text: str) -> str:
    """Normalize whitespace and strip HTML tags safely for ML processing."""
    if not text:
        return ""
    stripped = re.sub(r"<[^>]+>", " ", text)
    normalized = re.sub(r"\s+", " ", stripped).strip()
    return normalized


def build_email_document(subject: str = "", sender: str = "", body: str = "") -> str:
    """Combine subject, sender, and body into a uniform text document for TF-IDF."""
    parts = []
    clean_subject = clean_text(subject)
    clean_sender = clean_text(sender)
    clean_body = clean_text(body)

    if clean_subject:
        parts.append(f"subject {clean_subject}")
    if clean_sender:
        sender_tokens = clean_sender.replace("@", " ").replace(".", " ")
        parts.append(f"sender {clean_sender} {sender_tokens}")
    if clean_body:
        parts.append(clean_body)

    return " ".join(parts).strip()


def extract_urls(text: str) -> list[str]:
    """Extract unique HTTP(S), www, and bare shortener URLs from untrusted text."""
    if not text:
        return []

    found: list[str] = []
    seen: set[str] = set()

    for pattern in (_HTTP_URL_RE, _BARE_WWW_RE, _SHORTENER_BARE_RE):
        for match in pattern.findall(text):
            cleaned = match.rstrip(".,;:!?\"'")
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                found.append(cleaned)

    return found


def _is_ip_address(hostname: str) -> bool:
    """Return True if hostname is an IPv4, IPv6, or decimal/hex IP representation."""
    if not hostname:
        return False
    host = hostname.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if re.fullmatch(r"0x[0-9a-f]+|\d{8,10}", host, re.IGNORECASE):
        return True
    return False


def _root_domain(hostname: str) -> str:
    """Extract approximate registrable domain (last two labels) for brand checks."""
    parts = [p for p in hostname.lower().split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return hostname.lower()


def analyze_single_url(raw_url: str) -> dict[str, Any]:
    """Statically analyze a single URL for phishing indicators."""
    url = raw_url.strip()
    has_explicit_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url))
    parse_target = url if has_explicit_scheme else f"http://{url}"
    parsed = urlparse(parse_target)

    scheme = parsed.scheme.lower() if has_explicit_scheme else "none"
    hostname = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path or ''} {parsed.query or ''}".lower()

    is_https = scheme == "https"
    is_ip = _is_ip_address(hostname)
    root = _root_domain(hostname)
    is_shortener = hostname in URL_SHORTENERS or root in URL_SHORTENERS
    has_at_symbol = "@" in url
    has_punycode = "xn--" in hostname
    subdomain_count = max(0, hostname.count(".") - 1) if hostname and not is_ip else 0
    excessive_subdomains = subdomain_count >= 3
    hyphen_count = hostname.count("-")
    excessive_hyphens = hyphen_count >= 2
    suspicious_tld = any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS)
    unusual_port = parsed.port is not None and parsed.port not in (80, 443)
    long_url = len(url) > 75
    encoded_chars = url.count("%") >= 3

    impersonated_brands = [
        brand
        for brand in IMPERSONATION_BRANDS
        if brand in hostname and root not in OFFICIAL_DOMAINS
    ]
    suspicious_path_terms = [
        term
        for term in SUSPICIOUS_URL_TERMS
        if term in hostname or term in path_and_query
    ]

    flags: list[str] = []
    risk_score = 0

    if not is_https:
        flags.append("Missing HTTPS encryption")
        risk_score += 18
    if is_ip:
        flags.append("IP address used instead of domain name")
        risk_score += 35
    if is_shortener:
        flags.append("URL shortening service hides true destination")
        risk_score += 25
    if has_at_symbol:
        flags.append("Contains '@' credential/redirect deception symbol")
        risk_score += 30
    if has_punycode:
        flags.append("Punycode (xn--) IDN homograph pattern")
        risk_score += 30
    if suspicious_tld:
        flags.append("High-risk or commonly abused TLD")
        risk_score += 20
    if excessive_subdomains:
        flags.append(f"Excessive subdomains ({subdomain_count} levels)")
        risk_score += 18
    if excessive_hyphens:
        flags.append(f"Multiple hyphens in domain ({hyphen_count})")
        risk_score += 12
    if impersonated_brands:
        flags.append(f"Possible brand impersonation ({', '.join(impersonated_brands)})")
        risk_score += 30
    if suspicious_path_terms and (not is_https or impersonated_brands or suspicious_tld or excessive_subdomains or is_ip):
        flags.append(f"Suspicious security/login terms ({', '.join(suspicious_path_terms[:4])})")
        risk_score += 15
    elif len(suspicious_path_terms) >= 2:
        flags.append(f"Multiple credential-related URL terms ({', '.join(suspicious_path_terms[:4])})")
        risk_score += 12
    if unusual_port:
        flags.append(f"Non-standard port ({parsed.port})")
        risk_score += 20
    if long_url:
        flags.append(f"Unusually long URL ({len(url)} characters)")
        risk_score += 10
    if encoded_chars:
        flags.append("Heavy URL percent-encoding")
        risk_score += 12

    risk_score = min(100, risk_score)
    if risk_score >= 60:
        risk_level = "Critical"
    elif risk_score >= 35:
        risk_level = "High"
    elif risk_score >= 18:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    is_suspicious = risk_score >= 25 or is_ip or has_at_symbol or has_punycode or bool(impersonated_brands)

    return {
        "url": url,
        "scheme": scheme,
        "hostname": hostname or "unknown",
        "path": parsed.path or "/",
        "https_available": is_https,
        "is_ip_url": is_ip,
        "is_shortener": is_shortener,
        "is_suspicious": is_suspicious,
        "suspicious_domain": bool(suspicious_tld or impersonated_brands or has_punycode or excessive_hyphens),
        "risk_score": risk_score,
        "risk_level": risk_level,
        "flags": flags,
    }


def analyze_urls(urls: list[str]) -> dict[str, Any]:
    """Analyze a list of extracted URLs and aggregate summary statistics."""
    details = [analyze_single_url(u) for u in urls]
    return {
        "total_urls": len(details),
        "suspicious_count": sum(1 for d in details if d["is_suspicious"]),
        "ip_url_count": sum(1 for d in details if d["is_ip_url"]),
        "shortener_count": sum(1 for d in details if d["is_shortener"]),
        "non_https_count": sum(1 for d in details if not d["https_available"]),
        "suspicious_domain_count": sum(1 for d in details if d["suspicious_domain"]),
        "max_risk_score": max((d["risk_score"] for d in details), default=0),
        "urls": details,
    }


def detect_suspicious_keywords(text: str) -> dict[str, Any]:
    """Find suspicious phishing phrases grouped by threat category."""
    if not text:
        return {"total_matches": 0, "keywords": [], "categories": {}}

    lowered = text.lower()
    matched_terms: list[str] = []
    by_category: dict[str, list[str]] = {}

    for category, phrases in SUSPICIOUS_KEYWORDS.items():
        cat_hits: list[str] = []
        for phrase in phrases:
            pattern = r"\b" + re.escape(phrase) + r"\b"
            if re.search(pattern, lowered):
                cat_hits.append(phrase)
                if phrase not in matched_terms:
                    matched_terms.append(phrase)
        if cat_hits:
            by_category[category] = cat_hits

    return {
        "total_matches": len(matched_terms),
        "keywords": matched_terms,
        "categories": by_category,
    }


def extract_email_features(subject: str, sender: str, body: str) -> dict[str, Any]:
    """Extract textual, keyword, and URL features from an email."""
    combined_raw = f"{subject}\n{sender}\n{body}"
    urls = extract_urls(combined_raw)
    url_summary = analyze_urls(urls)
    keyword_summary = detect_suspicious_keywords(f"{subject} {body}")

    exclamation_count = body.count("!") + subject.count("!")
    uppercase_chars = sum(1 for c in f"{subject} {body}" if c.isupper())
    alpha_chars = sum(1 for c in f"{subject} {body}" if c.isalpha())
    uppercase_ratio = round((uppercase_chars / alpha_chars) * 100, 1) if alpha_chars > 0 else 0.0

    sender_domain = ""
    if "@" in sender:
        sender_domain = sender.split("@", 1)[1].strip().lower()

    return {
        "document_text": build_email_document(subject, sender, body),
        "character_count": len(body.strip()),
        "word_count": len(clean_text(f"{subject} {body}").split()),
        "exclamation_count": exclamation_count,
        "uppercase_ratio": uppercase_ratio,
        "sender_domain": sender_domain,
        "keywords": keyword_summary,
        "url_analysis": url_summary,
    }
