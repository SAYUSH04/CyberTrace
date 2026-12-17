"""MVP reviewer login: one account from .env, checked with HTTP Basic auth.

Replaced by real user accounts and roles later. The point now is that the
backend, not the dashboard, decides who may approve.
"""

import secrets

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from ..config import settings

# auto_error=False and no WWW-Authenticate header on the 401: that header makes the browser show its own
# login pop-up over the dashboard. The dashboard shows "Wrong reviewer username or password" itself.
security = HTTPBasic(auto_error=False)


def require_reviewer(credentials: HTTPBasicCredentials | None = Depends(security)) -> str:
    if credentials is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Reviewer login required")
    ok_user = secrets.compare_digest(credentials.username.encode(), settings.reviewer_username.encode())
    ok_pass = secrets.compare_digest(credentials.password.encode(), settings.reviewer_password.encode())
    if not (ok_user and ok_pass):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Wrong reviewer username or password")
    return credentials.username
