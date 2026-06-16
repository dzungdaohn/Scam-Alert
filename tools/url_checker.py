import httpx
import base64
import json
from urllib.parse import urlparse
from config import VIRUSTOTAL_API_KEY, GOOGLE_SAFE_BROWSING_KEY

# Các từ khóa đáng ngờ trong domain
SUSPICIOUS_KEYWORDS = [
    "login", "secure", "verify", "update", "confirm", "account",
    "banking", "paypal", "zalopay", "momo", "vietcombank", "techcombank",
    "mbbank", "bidv", "agribank", "vpbank", "tpbank", "acb",
    "free", "prize", "winner", "reward", "claim", "bonus"
]

def check_url(url: str) -> dict:
    """Kiểm tra URL qua VirusTotal, Google Safe Browsing, URLScan.io, và phân tích cấu trúc."""
    result = {
        "url": url,
        "sources": {},
        "risk_indicators": [],
        "overall_risk": "unknown"
    }

    # --- 1. Phân tích cấu trúc URL ---
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        result["domain"] = domain

        # Domain chứa từ khóa đáng ngờ
        flagged = [k for k in SUSPICIOUS_KEYWORDS if k in domain]
        if flagged:
            result["risk_indicators"].append(
                f"Domain chứa từ khóa nhạy cảm: {', '.join(flagged)}"
            )

        # URL quá dài, nhiều tham số — dấu hiệu phishing
        if len(url) > 150:
            result["risk_indicators"].append("URL dài bất thường (>150 ký tự)")

        # Dùng IP thay vì domain
        import re
        if re.match(r'^\d{1,3}(\.\d{1,3}){3}', domain):
            result["risk_indicators"].append("URL dùng địa chỉ IP thay vì tên miền")

        # Không có HTTPS
        if parsed.scheme == "http":
            result["risk_indicators"].append("Không dùng HTTPS — kết nối không mã hóa")

        result["sources"]["url_structure"] = {
            "scheme": parsed.scheme,
            "domain": domain,
            "path": parsed.path[:80]
        }
    except Exception as e:
        result["sources"]["url_structure"] = {"error": str(e)}

    # --- 2. VirusTotal ---
    if VIRUSTOTAL_API_KEY:
        try:
            url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
            resp = httpx.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers={"x-apikey": VIRUSTOTAL_API_KEY},
                timeout=12
            )
            if resp.status_code == 200:
                data = resp.json()
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                malicious = stats.get("malicious", 0)
                suspicious_count = stats.get("suspicious", 0)
                result["sources"]["virustotal"] = {
                    "malicious": malicious,
                    "suspicious": suspicious_count,
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0)
                }
                if malicious > 0:
                    result["risk_indicators"].append(
                        f"VirusTotal: {malicious} engine bảo mật xác nhận nguy hiểm"
                    )
                elif suspicious_count > 0:
                    result["risk_indicators"].append(
                        f"VirusTotal: {suspicious_count} engine bảo mật đánh dấu đáng ngờ"
                    )
            elif resp.status_code == 404:
                # URL chưa được scan, submit để scan
                result["sources"]["virustotal"] = {"status": "not_scanned_before"}
        except Exception as e:
            result["sources"]["virustotal"] = {"error": str(e)}
    else:
        result["sources"]["virustotal"] = {"status": "api_key_not_configured"}

    # --- 3. Google Safe Browsing ---
    if GOOGLE_SAFE_BROWSING_KEY:
        try:
            payload = {
                "client": {"clientId": "scam-alert-vn", "clientVersion": "1.0.0"},
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE", "SOCIAL_ENGINEERING",
                        "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}]
                }
            }
            resp = httpx.post(
                f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_SAFE_BROWSING_KEY}",
                json=payload, timeout=10
            )
            if resp.status_code == 200:
                data = resp.json()
                matches = data.get("matches", [])
                result["sources"]["google_safe_browsing"] = {
                    "threats_found": len(matches),
                    "threat_types": [m.get("threatType") for m in matches]
                }
                if matches:
                    types = ", ".join(set(m.get("threatType", "") for m in matches))
                    result["risk_indicators"].append(
                        f"Google Safe Browsing: phát hiện {types}"
                    )
        except Exception as e:
            result["sources"]["google_safe_browsing"] = {"error": str(e)}
    else:
        result["sources"]["google_safe_browsing"] = {"status": "api_key_not_configured"}

    # --- 4. URLScan.io (không cần API key) ---
    try:
        domain_only = urlparse(url).netloc
        resp = httpx.get(
            f"https://urlscan.io/api/v1/search/?q=domain:{domain_only}&size=3",
            timeout=10,
            headers={"User-Agent": "ScamAlert/1.0"}
        )
        if resp.status_code == 200:
            data = resp.json()
            scans = data.get("results", [])
            malicious_scans = [
                s for s in scans
                if s.get("verdicts", {}).get("overall", {}).get("malicious")
            ]
            result["sources"]["urlscan_io"] = {
                "total_scans": data.get("total", 0),
                "malicious_found": len(malicious_scans)
            }
            if malicious_scans:
                result["risk_indicators"].append(
                    f"URLScan.io: {len(malicious_scans)} lần quét xác nhận domain độc hại"
                )
    except Exception as e:
        result["sources"]["urlscan_io"] = {"error": str(e)}

    # --- Tổng hợp risk ---
    n = len(result["risk_indicators"])
    if n == 0:
        result["overall_risk"] = "low"
    elif n == 1:
        result["overall_risk"] = "medium"
    else:
        result["overall_risk"] = "high"

    return result
