import json
import re
from typing import Optional
from openai import OpenAI
from config import LLM_API_KEY, LLM_BASE_URL, LLM_MODEL, MAX_TOKENS
from prompts.system_prompt import SYSTEM_PROMPT
from tools.url_checker import check_url
from tools.phone_checker import check_phone_or_account
from tools.web_search import web_search

client = OpenAI(api_key=LLM_API_KEY, base_url=LLM_BASE_URL)

TOOL_DEFINITIONS = [
    {
        "type": "function",
        "function": {
            "name": "check_url",
            "description": (
                "Kiểm tra một URL/link có an toàn không — tra qua VirusTotal, Google Safe Browsing, URLScan.io "
                "và phân tích cấu trúc domain. Gọi khi phát hiện bất kỳ link nào trong nội dung."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "URL đầy đủ cần kiểm tra, bao gồm http:// hoặc https://"
                    }
                },
                "required": ["url"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "check_phone_or_account",
            "description": (
                "Tra cứu số điện thoại hoặc số tài khoản ngân hàng có trong danh sách lừa đảo không. "
                "Kiểm tra qua checkscam.vn, canhbaolua.vn và IPQualityScore."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "value": {
                        "type": "string",
                        "description": "Số điện thoại hoặc số tài khoản ngân hàng cần kiểm tra"
                    },
                    "type": {
                        "type": "string",
                        "enum": ["phone", "bank_account"],
                        "description": "Loại giá trị: 'phone' cho SĐT, 'bank_account' cho STK ngân hàng"
                    }
                },
                "required": ["value", "type"]
            }
        }
    },
    {
        "type": "function",
        "function": {
            "name": "web_search",
            "description": (
                "Tìm kiếm thông tin trên web về dấu hiệu lừa đảo, cảnh báo từ cộng đồng, "
                "báo chí Việt Nam. Dùng khi cần thêm bối cảnh về tổ chức, cá nhân, hay hình thức lừa đảo cụ thể."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Từ khóa tìm kiếm, nên bao gồm 'lừa đảo' hoặc 'scam' và thông tin cụ thể"
                    }
                },
                "required": ["query"]
            }
        }
    }
]


def _dispatch_tool(name: str, inputs: dict) -> str:
    try:
        if name == "check_url":
            result = check_url(inputs["url"])
        elif name == "check_phone_or_account":
            result = check_phone_or_account(inputs["value"], inputs["type"])
        elif name == "web_search":
            result = web_search(inputs["query"])
        else:
            result = {"error": f"Tool không tồn tại: {name}"}
    except Exception as e:
        result = {"error": str(e)}
    return json.dumps(result, ensure_ascii=False)


def _extract_json(text: str) -> Optional[dict]:
    try:
        return json.loads(text.strip())
    except json.JSONDecodeError:
        pass
    match = re.search(r"\{[\s\S]*\}", text)
    if match:
        try:
            return json.loads(match.group())
        except json.JSONDecodeError:
            pass
    return None


def analyze(
    text: Optional[str] = None,
    image_base64: Optional[str] = None,
    image_media_type: str = "image/jpeg"
) -> dict:
    """
    Phân tích nội dung nghi ngờ lừa đảo.

    Args:
        text: Văn bản, tin nhắn, URL, SĐT cần kiểm tra
        image_base64: Ảnh chụp màn hình dạng base64
        image_media_type: MIME type của ảnh (image/jpeg, image/png, ...)

    Returns:
        dict với risk_score, verdict, verdict_vi, red_flags, analysis, recommendation, sources_checked
    """
    if not text and not image_base64:
        return {"error": "Vui lòng cung cấp nội dung cần kiểm tra (văn bản hoặc hình ảnh)."}

    content = []
    if image_base64:
        content.append({
            "type": "image_url",
            "image_url": {"url": f"data:{image_media_type};base64,{image_base64}"}
        })

    user_text = text or (
        "Đây là ảnh chụp màn hình nội dung tôi nhận được. "
        "Hãy đọc toàn bộ text trong ảnh, trích xuất link, số điện thoại, số tài khoản "
        "và phân tích xem có phải lừa đảo không."
    )
    content.append({"type": "text", "text": user_text})

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": content}
    ]

    for iteration in range(12):
        response = client.chat.completions.create(
            model=LLM_MODEL,
            max_tokens=MAX_TOKENS,
            tools=TOOL_DEFINITIONS,
            messages=messages
        )

        choice = response.choices[0]

        if choice.finish_reason == "stop":
            text_content = choice.message.content or ""
            parsed = _extract_json(text_content)
            if parsed:
                return parsed
            return {
                "risk_score": 50,
                "verdict": "SUSPICIOUS",
                "verdict_vi": "Không xác định được",
                "red_flags": [],
                "analysis": text_content,
                "recommendation": "Vui lòng thử lại hoặc liên hệ hỗ trợ.",
                "sources_checked": []
            }

        elif choice.finish_reason == "tool_calls":
            messages.append({
                "role": "assistant",
                "content": choice.message.content,
                "tool_calls": [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {"name": tc.function.name, "arguments": tc.function.arguments}
                    }
                    for tc in choice.message.tool_calls
                ]
            })

            for tc in choice.message.tool_calls:
                inputs = json.loads(tc.function.arguments)
                output = _dispatch_tool(tc.function.name, inputs)
                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": output
                })
        else:
            break

    return {
        "error": "Không thể hoàn thành phân tích.",
        "risk_score": 50,
        "verdict": "SUSPICIOUS",
        "verdict_vi": "Không xác định",
        "red_flags": [],
        "analysis": "Đã xảy ra lỗi trong quá trình phân tích.",
        "recommendation": "Vui lòng thử lại.",
        "sources_checked": []
    }
