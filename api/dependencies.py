"""
FastAPI dependency providers for the Gadiel SOC public API.

Firebase token verification
---------------------------
Firebase auth is enforced when ``FIREBASE_SERVICE_ACCOUNT_PATH`` is set
in the environment (points to the service-account JSON downloaded from the
Firebase Console → Project Settings → Service Accounts).

When the variable is absent the dependency returns a synthetic dev-user
token so the API is usable locally without a Firebase project.  This is
intentional: the detection/enrichment/investigation pipeline has its own
authentication concerns; the public API layer adds auth as a separate
concern that should not block local development.

To enable Firebase in production:
    1. Download the service-account JSON from Firebase Console.
    2. Set FIREBASE_SERVICE_ACCOUNT_PATH=/path/to/service-account.json
       in the environment / .env file.
    3. ``pip install firebase-admin`` (or add to requirements.txt).
    4. Restart the server.

``firebase-admin`` is imported lazily so that the server starts normally
even when the package is not installed (dev mode).
"""

from __future__ import annotations

import logging
import os
from typing import Annotated, Any

from fastapi import Header, HTTPException, status

logger = logging.getLogger(__name__)

# Module-level singleton — initialised once on first auth attempt.
_firebase_app: Any = None
_firebase_initialised: bool = False


def _init_firebase() -> bool:
    """Attempt to initialise the Firebase Admin SDK.

    Returns:
        ``True`` if Firebase was successfully initialised (or was already
        initialised), ``False`` if the service-account path is not
        configured or ``firebase-admin`` is not installed.
    """
    global _firebase_app, _firebase_initialised

    if _firebase_initialised:
        return _firebase_app is not None

    _firebase_initialised = True
    service_account_path = os.getenv("FIREBASE_SERVICE_ACCOUNT_PATH", "").strip()

    if not service_account_path:
        logger.info(
            "FIREBASE_SERVICE_ACCOUNT_PATH not set — running in dev mode "
            "(token verification disabled)."
        )
        return False

    try:
        import firebase_admin
        from firebase_admin import credentials

        cred = credentials.Certificate(service_account_path)
        _firebase_app = firebase_admin.initialize_app(cred)
        logger.info(
            "Firebase Admin SDK initialised.",
            extra={"service_account_path": service_account_path},
        )
        return True
    except ImportError:
        logger.warning(
            "firebase-admin package is not installed. "
            "Run `pip install firebase-admin` to enable token verification. "
            "Running in dev mode."
        )
        return False
    except Exception as exc:
        logger.error(
            "Failed to initialise Firebase Admin SDK.",
            extra={"error": str(exc)},
            exc_info=True,
        )
        return False


async def verify_firebase_token(
    authorization: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    """Verify the Firebase ID token supplied in the ``Authorization`` header.

    If Firebase is not configured (``FIREBASE_SERVICE_ACCOUNT_PATH`` unset
    or ``firebase-admin`` not installed), the check is bypassed and a
    synthetic dev-user dict is returned.

    Args:
        authorization: Value of the ``Authorization`` HTTP header.

    Returns:
        The decoded Firebase token payload (a dict with ``uid``, ``email``,
        etc.), or a synthetic dev-user dict in dev mode.

    Raises:
        HTTPException 401: Token is missing or invalid.
        HTTPException 403: Token is valid but the email is not verified.
    """
    firebase_enabled = _init_firebase()

    if not firebase_enabled:
        # Dev mode — no auth enforcement.
        return {"uid": "dev-user", "email": "dev@gadiel.local", "email_verified": True}

    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header must be 'Bearer <firebase-id-token>'.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = authorization.split(" ", 1)[1].strip()

    try:
        from firebase_admin import auth as firebase_auth

        decoded: dict[str, Any] = firebase_auth.verify_id_token(token)
    except Exception as exc:
        logger.warning(
            "Firebase token verification failed.",
            extra={"error": str(exc)},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired Firebase token: {exc}",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not decoded.get("email_verified", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Firebase account email is not verified.",
        )

    return decoded