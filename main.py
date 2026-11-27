
import os
import json
import hmac
import hashlib
import sqlite3
import time

from urllib.parse import parse_qsl
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI(title="AMA P2P PRO")

BOT_TOKEN = os.environ["9049583867:AAHwtJXoX9aEKbD67weBVnvJ7JZG4gfbSiM"]
OWNER_ID = int(os.environ["8908747830"])
DB_NAME = "ama_users.db"


def init_db():
    with sqlite3.connect(DB_NAME) as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                telegram_id INTEGER PRIMARY KEY,
                access INTEGER DEFAULT 0,
                blocked INTEGER DEFAULT 0,
                updated_at INTEGER
            )
        """)


init_db()


def verify_telegram(init_data):
    if not init_data:
        raise HTTPException(401, "Нет данных Telegram")

    data = dict(parse_qsl(init_data))
    received_hash = data.pop("hash", None)

    if not received_hash:
        raise HTTPException(401, "Некорректные данные")

    check_string = "\n".join(
        f"{key}={value}" for key, value in sorted(data.items())
    )

    secret = hmac.new(
        b"WebAppData",
        BOT_TOKEN.encode(),
        hashlib.sha256
    ).digest()

    calculated_hash = hmac.new(
        secret,
        check_string.encode(),
        hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(calculated_hash, received_hash):
        raise HTTPException(401, "Проверка Telegram не пройдена")

    auth_date = int(data.get("auth_date", "0"))

    if time.time() - auth_date > 86400:
        raise HTTPException(401, "Данные устарели")

    user = json.loads(data["user"])
    return int(user["id"])


def get_user(telegram_id):
    with sqlite3.connect(DB_NAME) as db:
        return db.execute(
            "SELECT access, blocked FROM users WHERE telegram_id = ?",
            (telegram_id,)
        ).fetchone()


class UserRequest(BaseModel):
    telegram_id: int


@app.get("/")
def home():
    return {
        "service": "AMA P2P PRO",
        "status": "online"
    }


@app.get("/api/access")
def check_access(
    x_telegram_init_data: str = Header(default="")
):
    user_id = verify_telegram(x_telegram_init_data)
    user = get_user(user_id)

    if user_id == OWNER_ID:
        return {"access": True, "owner": True}

    if not user:
        return {
            "access": False,
            "message": "Доступ ещё не выдан"
        }

    access, blocked = user

    return {
        "access": bool(access) and not bool(blocked),
        "owner": False
    }


@app.post("/api/admin/grant")
def grant_access(
    request: UserRequest,
    x_telegram_init_data: str = Header(default="")
):
    admin_id = verify_telegram(x_telegram_init_data)

    if admin_id != OWNER_ID:
        raise HTTPException(403, "Нет прав администратора")

    with sqlite3.connect(DB_NAME) as db:
        db.execute("""
            INSERT INTO users
            (telegram_id, access, blocked, updated_at)
            VALUES (?, 1, 0, ?)
            ON CONFLICT(telegram_id)
            DO UPDATE SET
                access=1,
                blocked=0,
                updated_at=?
        """, (
            request.telegram_id,
            int(time.time()),
            int(time.time())
        ))

    return {
        "success": True,
        "message": "Доступ выдан"
    }


@app.post("/api/admin/revoke")
def revoke_access(
    request: UserRequest,
    x_telegram_init_data: str = Header(default="")
):
    admin_id = verify_telegram(x_telegram_init_data)

    if admin_id != OWNER_ID:
        raise HTTPException(403, "Нет прав администратора")

    if request.telegram_id == OWNER_ID:
        raise HTTPException(400, "Нельзя отозвать доступ владельца")

    with sqlite3.connect(DB_NAME) as db:
        db.execute("""
            UPDATE users
            SET access=0, updated_at=?
            WHERE telegram_id=?
        """, (int(time.time()), request.telegram_id))

    return {
        "success": True,
        "message": "Доступ отозван"
    }


@app.post("/api/admin/block")
def block_user(
    request: UserRequest,
    x_telegram_init_data: str = Header(default="")
):
    admin_id = verify_telegram(x_telegram_init_data)

    if admin_id != OWNER_ID:
        raise HTTPException(403, "Нет прав администратора")

    if request.telegram_id == OWNER_ID:
        raise HTTPException(400, "Нельзя заблокировать владельца")

    with sqlite3.connect(DB_NAME) as db:
        db.execute("""
            INSERT INTO users
            (telegram_id, blocked, updated_at)
            VALUES (?, 1, ?)
            ON CONFLICT(telegram_id)
            DO UPDATE SET
                blocked=1,
                updated_at=?
        """, (
            request.telegram_id,
            int(time.time()),
            int(time.time())
        ))

    return {
        "success": True,
        "message": "Пользователь заблокирован"
    }
