import os
import re
import sqlite3
import time
import uuid
import secrets
from pathlib import Path
from typing import Optional
from fastapi import FastAPI, File, Form, UploadFile, HTTPException
from fastapi.responses import HTMLResponse, FileResponse
import bcrypt

app = FastAPI(title="DropVault | randomtool.online")

UPLOAD_DIR = Path("uploads")
UPLOAD_DIR.mkdir(exist_ok=True)
DB_PATH = "files.db"
MAX_FILE_SIZE = 25 * 1024 * 1024  # 25 MB

def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS files (
                id TEXT PRIMARY KEY,
                original_name TEXT NOT NULL,
                stored_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                downloads INTEGER DEFAULT 0
            )
        """)

init_db()

def cleanup_expired():
    now = int(time.time())
    with sqlite3.connect(DB_PATH) as conn:
        expired = conn.execute("SELECT id, stored_name FROM files WHERE expires_at < ?", (now,)).fetchall()
        for file_id, stored_name in expired:
            file_path = UPLOAD_DIR / stored_name
            if file_path.exists():
                file_path.unlink()
            conn.execute("DELETE FROM files WHERE id = ?", (file_id,))

@app.get("/", response_class=HTMLResponse)
async def home():
    with open("index.html", "r", encoding="utf-8") as f:
        return f.read()

@app.get("/d/{file_id}", response_class=HTMLResponse)
async def direct_receive_page(file_id: str):
    cleanup_expired()
    with open("index.html", "r", encoding="utf-8") as f:
        return f.read()

@app.get("/api/info/{file_id}")
async def file_info(file_id: str):
    cleanup_expired()
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT original_name, expires_at FROM files WHERE id = ?", (file_id.strip(),)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="File ID not found or expired.")
    return {"id": file_id.strip(), "filename": row[0], "expires_at": row[1]}

@app.post("/api/upload")
async def upload_file(
    file: UploadFile = File(...),
    password: str = Form(...),
    expiry_hours: int = Form(24),
    custom_id: Optional[str] = Form(None)
):
    cleanup_expired()

    if not password or len(password) < 4:
        raise HTTPException(status_code=400, detail="Password must be at least 4 characters.")

    contents = await file.read()
    if len(contents) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="File exceeds 25 MB limit.")

    if custom_id and custom_id.strip():
        clean_id = custom_id.strip()
        if not re.match(r"^[a-zA-Z0-9_-]{3,24}$", clean_id):
            raise HTTPException(status_code=400, detail="Custom ID must be 3-24 characters (letters, numbers, - or _).")
        with sqlite3.connect(DB_PATH) as conn:
            exists = conn.execute("SELECT 1 FROM files WHERE id = ?", (clean_id,)).fetchone()
            if exists:
                raise HTTPException(status_code=409, detail="That File ID is already in use. Choose another or leave blank.")
        file_id = clean_id
    else:
        file_id = secrets.token_urlsafe(5)

    stored_name = str(uuid.uuid4())
    file_path = UPLOAD_DIR / stored_name

    with open(file_path, "wb") as f:
        f.write(contents)

    pw_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
    expires_at = int(time.time()) + (expiry_hours * 3600)

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO files (id, original_name, stored_name, password_hash, expires_at) VALUES (?, ?, ?, ?, ?)",
            (file_id, file.filename, stored_name, pw_hash, expires_at)
        )

    return {"id": file_id, "filename": file.filename, "expires_in_hours": expiry_hours}

@app.post("/api/download/{file_id}")
async def download_file(file_id: str, password: str = Form(...)):
    cleanup_expired()
    clean_id = file_id.strip()
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute(
            "SELECT original_name, stored_name, password_hash FROM files WHERE id = ?",
            (clean_id,)
        ).fetchone()

    if not row:
        raise HTTPException(status_code=404, detail="File ID not found or expired.")

    original_name, stored_name, pw_hash = row
    if not bcrypt.checkpw(password.encode("utf-8"), pw_hash.encode("utf-8")):
        raise HTTPException(status_code=401, detail="Invalid password for this File ID.")

    file_path = UPLOAD_DIR / stored_name
    if not file_path.exists():
        raise HTTPException(status_code=404, detail="File missing from storage.")

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("UPDATE files SET downloads = downloads + 1 WHERE id = ?", (clean_id,))

    return FileResponse(path=file_path, filename=original_name, media_type="application/octet-stream")
