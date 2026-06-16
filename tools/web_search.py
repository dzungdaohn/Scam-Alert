import httpx
from bs4 import BeautifulSoup
import urllib.parse


def _ddg_lite(query: str, max_results: int) -> list:
    resp = httpx.post(
        "https://lite.duckduckgo.com/lite/",
        data={"q": query},
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; ScamAlert/1.0)",
            "Content-Type": "application/x-www-form-urlencoded",
            "Referer": "https://lite.duckduckgo.com/",
        },
        timeout=15,
        follow_redirects=True,
    )
    if resp.status_code != 200:
        raise Exception(f"DDG Lite HTTP {resp.status_code}")
    soup = BeautifulSoup(resp.text, "html.parser")
    results = []
    rows = soup.find_all("tr")
    i = 0
    while i < len(rows) and len(results) < max_results:
        a = rows[i].find("a", class_="result-link")
        if a:
            title = a.get_text(strip=True)
            url = a.get("href", "")
            snippet = ""
            if i + 1 < len(rows):
                td = rows[i + 1].find("td", class_="result-snippet")
                if td:
                    snippet = td.get_text(strip=True)
            results.append({"title": title, "url": url, "snippet": snippet})
        i += 1
    return results


def _ddg_json(query: str, max_results: int) -> list:
    resp = httpx.get(
        "https://api.duckduckgo.com/",
        params={"q": query, "format": "json", "no_html": "1", "skip_disambig": "1"},
        headers={"User-Agent": "ScamAlert/1.0"},
        timeout=12,
        follow_redirects=True,
    )
    if resp.status_code != 200:
        raise Exception(f"DDG JSON HTTP {resp.status_code}")
    data = resp.json()
    results = []
    if data.get("AbstractText") and data.get("AbstractURL"):
        results.append({
            "title": data.get("Heading", query),
            "url": data["AbstractURL"],
            "snippet": data["AbstractText"][:300],
        })
    for topic in data.get("RelatedTopics", [])[:max_results]:
        if isinstance(topic, dict) and topic.get("Text") and topic.get("FirstURL"):
            results.append({
                "title": topic["Text"][:80],
                "url": topic["FirstURL"],
                "snippet": topic["Text"][:200],
            })
        if len(results) >= max_results:
            break
    return results


def web_search(query: str, max_results: int = 5) -> dict:
    results = []
    errors = []

    try:
        results = _ddg_lite(query, max_results)
    except Exception as e:
        errors.append(f"DDG Lite: {e}")

    if not results:
        try:
            results = _ddg_json(query, max_results)
        except Exception as e:
            errors.append(f"DDG JSON: {e}")

    if results:
        return {"query": query, "count": len(results), "results": results}

    return {
        "query": query,
        "count": 0,
        "results": [],
        "error": "; ".join(errors),
        "note": "Search unavailable. Claude will use built-in knowledge.",
    }
