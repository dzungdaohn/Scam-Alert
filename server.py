import base64
import uvicorn
from fastapi import FastAPI, UploadFile, File, Form, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pathlib import Path
from agent import analyze

app = FastAPI(title="ScamAlert API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"]
)


@app.get("/")
def root():
    """Serve giao diện web."""
    index = Path("index.html")
    if index.exists():
        return FileResponse("index.html")
    return {"message": "ScamAlert API đang chạy. Dùng POST /analyze/text hoặc /analyze/image."}


@app.post("/analyze/text")
async def analyze_text(text: str = Form(...)):
    """Phân tích văn bản, URL, số điện thoại, số tài khoản."""
    if not text.strip():
        raise HTTPException(status_code=400, detail="Nội dung không được để trống.")
    result = analyze(text=text.strip())
    return JSONResponse(content=result)


@app.post("/analyze/image")
async def analyze_image(
    file: UploadFile = File(...),
    note: str = Form(default="")
):
    """Phân tích ảnh chụp màn hình (có thể kèm ghi chú)."""
    allowed_types = {"image/jpeg", "image/jpg", "image/png", "image/webp", "image/gif"}
    content_type = file.content_type or "image/jpeg"

    if content_type not in allowed_types:
        raise HTTPException(
            status_code=400,
            detail=f"Định dạng không hỗ trợ: {content_type}. Dùng JPG, PNG, WEBP."
        )

    raw = await file.read()
    if len(raw) > 5 * 1024 * 1024:  # 5MB limit
        raise HTTPException(status_code=400, detail="File ảnh quá lớn (tối đa 5MB).")

    image_b64 = base64.b64encode(raw).decode()
    extra_text = note.strip() if note.strip() else None
    result = analyze(text=extra_text, image_base64=image_b64, image_media_type=content_type)
    return JSONResponse(content=result)


@app.get("/health")
def health():
    return {"status": "ok", "service": "ScamAlert API"}


if __name__ == "__main__":
    uvicorn.run("server:app", host="0.0.0.0", port=8000, reload=True)
