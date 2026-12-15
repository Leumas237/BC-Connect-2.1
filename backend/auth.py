"""Mots de passe (PBKDF2) et sessions par jeton opaque, avec support Clerk JWT.

Authentification double pendant la période de transition :
- Token opaque historique (sessions DB) — pour les comptes existants
- JWT Clerk — pour les nouveaux comptes créés via Clerk
"""
import hashlib
import hmac
import json
import secrets
import time
import urllib.request
import urllib.error

from fastapi import Depends, HTTPException, Request

from . import config

from .db import get_db

PBKDF2_ITERATIONS = 200_000

# Clés Clerk (configurables via variables d'environnement)
CLERK_PUBLISHABLE_KEY = config.CLERK_PUBLISHABLE_KEY
CLERK_SECRET_KEY = config.CLERK_SECRET_KEY
CLERK_ISSUER = config.CLERK_ISSUER

# Cache de vérification des sessions Clerk (évite trop d'appels API)
_clerk_session_cache = {}
_clerk_cache_ttl = 60  # secondes


def hash_password(password: str, salt: str) -> str:
    dk = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt), PBKDF2_ITERATIONS
    )
    return dk.hex()


def new_salt() -> str:
    return secrets.token_hex(16)


def verify_password(password: str, salt: str, expected_hash: str) -> bool:
    return hmac.compare_digest(hash_password(password, salt), expected_hash)


def verify_clerk_token(token: str) -> int | None:
    """Vérifie un token de session Clerk via l'API REST Clerk.

    Retourne le user_id si le token est valide et actif, None sinon.
    """
    now = time.time()
    if token in _clerk_session_cache:
        cached_time, cached_user_id = _clerk_session_cache[token]
        if now - cached_time < _clerk_cache_ttl:
            return cached_user_id

    try:
        req = urllib.request.Request(
            f"https://api.clerk.com/v1/sessions/{token}/verify",
            headers={"Authorization": f"Bearer {CLERK_SECRET_KEY}"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode())
            if data.get("status") == "active":
                user_id = data.get("user_id")
                if user_id:
                    _clerk_session_cache[token] = (now, int(user_id))
                    return int(user_id)
    except Exception:
        pass

    _clerk_session_cache.pop(token, None)
    return None


def create_session(user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    with get_db() as db:
        db.execute(
            "INSERT INTO sessions (token, user_id) VALUES (%s, %s)", (token, user_id)
        )
    return token


def user_id_from_token(token: str) -> int | None:
    if not token:
        return None
    with get_db() as db:
        row = db.execute(
            "SELECT user_id FROM sessions WHERE token = %s", (token,)
        ).fetchone()
        if row:
            # trace d'activité pour le badge « actif récemment »
            db.execute(
                "UPDATE users SET last_seen = CURRENT_TIMESTAMP WHERE id = %s",
                (row["user_id"],),
            )
    return row["user_id"] if row else None


def current_user_id(request: Request) -> int:
    auth = request.headers.get("Authorization", "")
    token = auth.removeprefix("Bearer ").strip()
    if not token:
        raise HTTPException(status_code=401, detail="Non connecté")

    # 1. Essayer Clerk d'abord (nouveaux comptes)
    user_id = verify_clerk_token(token)
    if user_id is not None:
        return user_id

    # 2. Fallback sur le token opaque historique (comptes existants)
    user_id = user_id_from_token(token)
    if user_id is not None:
        return user_id

    raise HTTPException(status_code=401, detail="Non connecté")


def current_approved_id(request: Request) -> int:
    """Utilisateur validé par un admin (et non banni) : requis pour
    la découverte, les swipes et les matchs."""
    user_id = current_user_id(request)
    with get_db() as db:
        row = db.execute(
            "SELECT approved, banned FROM users WHERE id = %s", (user_id,)
        ).fetchone()
    if not row or row["banned"]:
        raise HTTPException(status_code=403, detail="Ce compte a été suspendu")
    if not row["approved"]:
        raise HTTPException(
            status_code=403, detail="Ton inscription attend encore la validation"
        )
    return user_id


def current_admin_id(request: Request) -> int:
    user_id = current_user_id(request)
    with get_db() as db:
        row = db.execute(
            "SELECT is_admin FROM users WHERE id = %s", (user_id,)
        ).fetchone()
    if not row or not row["is_admin"]:
        raise HTTPException(status_code=403, detail="Réservé aux administrateurs")
    return user_id


CurrentUser = Depends(current_user_id)
CurrentApproved = Depends(current_approved_id)
CurrentAdmin = Depends(current_admin_id)
