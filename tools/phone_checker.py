import httpx
import re
from bs4 import BeautifulSoup
from config import IPQS_API_KEY


def _clean_number(value: str) -> str:
    """Loại bỏ tất cả ký tự không phải số."""
    return re.sub(r"[^\d]", "", value)


def check_phone_or_account(value: str, type: str) -> dict:
    """Kiểm tra số điện thoại hoặc số tài khoản ngân hàng."""
    clean = _clean_number(value)
    result = {
        "value": value,
        "clean_value": clean,
        "type": type,
        "sources": {},
        "risk_indicators": [],
        "overall_risk": "unknown"
    }

    # --- 1. Kiểm tra định dạng cơ bản (VN phone) ---
    if type == "phone":
        vn_prefixes = [
            "032", "033", "034", "035", "036", "037", "038", "039",  # Viettel
            "070", "076", "077", "078", "079",                        # Mobifone
            "056", "058", "059",                                       # Vietnamobile
            "081", "082", "083", "084", "085", "086", "089",          # Vinaphone
            "096", "097", "098", "086", "089",
        ]
        if len(clean) == 10 and not any(clean.startswith(p) for p in vn_prefixes):
            result["risk_indicators"].append(
                "Số điện thoại có đầu số không phổ biến tại Việt Nam"
            )
        if len(clean) not in [10, 11]:
            result["risk_indicators"].append(
                f"Số điện thoại có độ dài bất thường ({len(clean)} chữ số)"
            )

    # --- 2. checkscam.vn scrape ---
    try:
        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            )
        }
        resp = httpx.get(
            f"https://checkscam.vn/{clean}",
            headers=headers,
            timeout=12,
            follow_redirects=True
        )
        if resp.status_code == 200:
            soup = BeautifulSoup(resp.text, "html.parser")
            page_text = soup.get_text(separator=" ").lower()

            scam_keywords = ["lừa đảo", "scam", "cảnh báo", "báo cáo", "tố cáo", "nguy hiểm"]
            found_keywords = [k for k in scam_keywords if k in page_text]

            # Thử lấy số lượng báo cáo
            report_count = 0
            count_patterns = re.findall(r"(\d+)\s*(báo cáo|lượt|report)", page_text)
            if count_patterns:
                report_count = int(count_patterns[0][0])

            result["sources"]["checkscam_vn"] = {
                "url_checked": f"https://checkscam.vn/{clean}",
                "keywords_found": found_keywords,
                "report_count": report_count,
                "has_reports": len(found_keywords) > 0
            }

            if found_keywords:
                msg = f"checkscam.vn: có báo cáo lừa đảo"
                if report_count > 0:
                    msg += f" ({report_count} lượt tố cáo)"
                result["risk_indicators"].append(msg)
        else:
            result["sources"]["checkscam_vn"] = {"status": f"http_{resp.status_code}"}
    except Exception as e:
        result["sources"]["checkscam_vn"] = {"error": str(e)}

    # --- 3. canhbaolua.vn scrape ---
    try:
        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            )
        }
        search_url = f"https://canhbaolua.vn/?s={clean}"
        resp = httpx.get(search_url, headers=headers, timeout=12, follow_redirects=True)
        if resp.status_code == 200:
            soup = BeautifulSoup(resp.text, "html.parser")
            page_text = soup.get_text(separator=" ").lower()
            found = clean in page_text or value in page_text
            result["sources"]["canhbaolua_vn"] = {
                "url_checked": search_url,
                "found_in_page": found
            }
            if found and ("lừa đảo" in page_text or "scam" in page_text):
                result["risk_indicators"].append(
                    "canhbaolua.vn: xuất hiện trong cảnh báo cộng đồng"
                )
    except Exception as e:
        result["sources"]["canhbaolua_vn"] = {"error": str(e)}

    # --- 4. IPQualityScore (phone only) ---
    if type == "phone" and IPQS_API_KEY:
        try:
            resp = httpx.get(
                f"https://ipqualityscore.com/api/json/phone/{IPQS_API_KEY}/{clean}",
                params={"country[]": "VN", "strictness": 1},
                timeout=12
            )
            if resp.status_code == 200:
                data = resp.json()
                fraud_score = data.get("fraud_score", 0)
                result["sources"]["ipqualityscore"] = {
                    "fraud_score": fraud_score,
                    "line_type": data.get("line_type", "unknown"),
                    "carrier": data.get("carrier", "unknown"),
                    "active": data.get("active", None),
                    "prepaid": data.get("prepaid", None),
                    "risky": data.get("risky", False)
                }
                if fraud_score >= 80:
                    result["risk_indicators"].append(
                        f"IPQualityScore: fraud score rất cao ({fraud_score}/100)"
                    )
                elif fraud_score >= 60:
                    result["risk_indicators"].append(
                        f"IPQualityScore: fraud score đáng ngờ ({fraud_score}/100)"
                    )
                if data.get("risky"):
                    result["risk_indicators"].append("IPQualityScore: đánh dấu là rủi ro")
        except Exception as e:
            result["sources"]["ipqualityscore"] = {"error": str(e)}
    elif not IPQS_API_KEY:
        result["sources"]["ipqualityscore"] = {"status": "api_key_not_configured"}

    # --- Tổng hợp risk ---
    n = len(result["risk_indicators"])
    if n == 0:
        result["overall_risk"] = "low"
    elif n == 1:
        result["overall_risk"] = "medium"
    else:
        result["overall_risk"] = "high"

    return result
