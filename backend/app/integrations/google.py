import secrets
import time
from urllib.parse import urlencode

import httpx

from app.core.config import settings


GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"

GOOGLE_SCOPES = [
    "openid",
    "email",
    "profile",
]

# Temporary state storage for local development.
# Use persistent shared storage for production.
_pending_google_states = {}

STATE_LIFETIME_SECONDS = 600


def create_google_authorization(user_id: str, supabase_access_token: str):
    state = secrets.token_urlsafe(32)

    _pending_google_states[state] = {
        "user_id": user_id,
        "supabase_access_token": supabase_access_token,
        "expires_at": time.time() + STATE_LIFETIME_SECONDS,
    }

    params = {
        "client_id": settings.GOOGLE_CLIENT_ID,
        "redirect_uri": settings.GOOGLE_REDIRECT_URI,
        "response_type": "code",
        "scope": " ".join(GOOGLE_SCOPES),
        "state": state,
        "access_type": "offline",
        "include_granted_scopes": "true",
        "prompt": "consent",
    }

    return {
        "authorization_url": f"{GOOGLE_AUTH_URL}?{urlencode(params)}",
        "state": state,
    }


def consume_google_state(state: str):
    if not state:
        raise ValueError("Google OAuth state is missing.")

    state_data = _pending_google_states.pop(state, None)

    if not state_data:
        raise ValueError("Invalid or already-used Google OAuth state.")

    if time.time() > state_data["expires_at"]:
        raise ValueError("Google OAuth state has expired. Please reconnect.")

    return state_data


async def exchange_google_code(code: str):
    if not code:
        raise ValueError("Google authorization code is missing.")

    data = {
        "code": code,
        "client_id": settings.GOOGLE_CLIENT_ID,
        "client_secret": settings.GOOGLE_CLIENT_SECRET,
        "redirect_uri": settings.GOOGLE_REDIRECT_URI,
        "grant_type": "authorization_code",
    }

    async with httpx.AsyncClient(timeout=20.0) as client:
        response = await client.post(
            GOOGLE_TOKEN_URL,
            data=data,
        )

    if response.status_code != 200:
        raise ValueError("Google authorization code exchange failed.")

    tokens = response.json()

    if not tokens.get("access_token"):
        raise ValueError("Google did not return an access token.")

    return tokens


async def get_google_profile(access_token: str):
    headers = {
        "Authorization": f"Bearer {access_token}"
    }

    async with httpx.AsyncClient(timeout=20.0) as client:
        response = await client.get(
            GOOGLE_USERINFO_URL,
            headers=headers,
        )

    if response.status_code != 200:
        raise ValueError("Could not retrieve Google user profile.")

    profile = response.json()

    if not profile.get("sub"):
        raise ValueError("Google profile ID is missing.")

    return {
        "id": profile["sub"],
        "email": profile.get("email"),
        "display_name": profile.get("name"),
        "email_verified": profile.get("email_verified", False),
        "picture": profile.get("picture"),
    }


async def refresh_google_tokens(refresh_token: str):
    data = {
        "client_id": settings.GOOGLE_CLIENT_ID,
        "client_secret": settings.GOOGLE_CLIENT_SECRET,
        "refresh_token": refresh_token,
        "grant_type": "refresh_token",
    }

    async with httpx.AsyncClient(timeout=20.0) as client:
        response = await client.post(
            GOOGLE_TOKEN_URL,
            data=data,
        )

    if response.status_code != 200:
        raise ValueError("Google token refresh failed. Reauthorization may be required.")

    tokens = response.json()

    if not tokens.get("access_token"):
        raise ValueError("Google did not return a refreshed access token.")

    return tokens

def get_google_app_discovery_capabilities():
    """
    Describe which third-party application information
    Google makes available to the Privacy Agent.
    """
    return {
        "provider": "Google",
        "automatic_discovery_available": False,
        "complete_application_list_available": False,
        "permission_details_available": False,
        "upload_required": True,
        "supported_upload_formats": ["json", "csv"],
        "message": (
            "Google does not provide a general public API "
            "for retrieving a user's complete list of connected "
            "third-party applications and their permissions. "
            "Users must upload their Google account security "
            "or connected-app information."
        )
    }