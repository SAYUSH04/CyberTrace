"""MVP reviewer login: one account from .env, checked with HTTP Basic auth.

Replaced by real user accounts and roles later. The point now is that the
backend, not the dashboard, decides who may approve.
"""

import secrets

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from ..config import settings

security = HTTPBasic()


def require_reviewer(credentials: HTTPBasicCredentials = Depends(security)) -> str:
    ok_user = secrets.compare_digest(credentials.username.encode(), settings.reviewer_username.encode())
    ok_pass = secrets.compare_digest(credentials.password.encode(), settings.reviewer_password.encode())
    if not (ok_user and ok_pass):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Wrong reviewer username or password",
                            headers={"WWW-Authenticate": "Basic"})
    return credentials.username
