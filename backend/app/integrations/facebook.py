import secrets
import time
from urllib.parse import urlencode

import httpx

from app.core.config import settings


META_GRAPH_API_VERSION = "v27.0"

META_AUTH_URL = (
    f"https://www.facebook.com/{META_GRAPH_API_VERSION}/dialog/oauth"
)

META_TOKEN_URL = (
    f"https://graph.facebook.com/{META_GRAPH_API_VERSION}/oauth/access_token"
)

META_GRAPH_URL = (
    f"https://graph.facebook.com/{META_GRAPH_API_VERSION}"
)

META_SCOPES = [
    "public_profile",
    "email",
]

# Temporary state storage.
# Replace with shared persistent storage before production deployment.
_pending_meta_states = {}

STATE_LIFETIME_SECONDS = 600


def create_meta_authorization(
    user_id: str,
    supabase_access_token: str,
):
    if not settings.META_REDIRECT_URI:
        raise ValueError(
            "Meta redirect URI has not been configured."
        )

    state = secrets.token_urlsafe(32)

    _pending_meta_states[state] = {
        "user_id": user_id,
        "supabase_access_token": supabase_access_token,
        "expires_at": time.time() + STATE_LIFETIME_SECONDS,
    }

    params = {
        "client_id": settings.META_APP_ID,
        "redirect_uri": settings.META_REDIRECT_URI,
        "response_type": "code",
        "scope": ",".join(META_SCOPES),
        "state": state,
    }

    return {
        "authorization_url": (
            f"{META_AUTH_URL}?{urlencode(params)}"
        ),
        "state": state,
    }


def consume_meta_state(state: str):
    if not state:
        raise ValueError("Meta OAuth state is missing.")

    state_data = _pending_meta_states.pop(state, None)

    if not state_data:
        raise ValueError(
            "Invalid or already-used Meta OAuth state."
        )

    if time.time() > state_data["expires_at"]:
        raise ValueError(
            "Meta OAuth state has expired. Please reconnect."
        )

    return state_data


async def exchange_meta_code(code: str):
    if not code:
        raise ValueError(
            "Meta authorization code is missing."
        )

    if not settings.META_REDIRECT_URI:
        raise ValueError(
            "Meta redirect URI has not been configured."
        )

    params = {
        "client_id": settings.META_APP_ID,
        "client_secret": settings.META_APP_SECRET,
        "redirect_uri": settings.META_REDIRECT_URI,
        "code": code,
    }

    async with httpx.AsyncClient(timeout=20.0) as client:
        response = await client.get(
            META_TOKEN_URL,
            params=params,
        )

    if response.status_code != 200:
        raise ValueError(
            "Meta authorization code exchange failed."
        )

    tokens = response.json()

    if not tokens.get("access_token"):
        raise ValueError(
            "Meta did not return an access token."
        )

    return tokens


async def exchange_meta_long_lived_token(
    short_lived_token: str,
):
    if not short_lived_token:
        raise ValueError(
            "Meta access token is missing."
        )

    params = {
        "grant_type": "fb_exchange_token",
        "client_id": settings.META_APP_ID,
        "client_secret": settings.META_APP_SECRET,
        "fb_exchange_token": short_lived_token,
    }

    async with httpx.AsyncClient(timeout=20.0) as client:
        response = await client.get(
            META_TOKEN_URL,
            params=params,
        )

    if response.status_code != 200:
        raise ValueError(
            "Meta long-lived token exchange failed."
        )

    tokens = response.json()

    if not tokens.get("access_token"):
        raise ValueError(
            "Meta did not return a long-lived access token."
        )

    return tokens


async def get_meta_profile(access_token: str):
    params = {
        "fields": "id,name,email",
        "access_token": access_token,
    }

    async with httpx.AsyncClient(timeout=20.0) as client:
        response = await client.get(
            f"{META_GRAPH_URL}/me",
            params=params,
        )

    if response.status_code != 200:
        raise ValueError(
            "Could not retrieve Meta user profile."
        )

    profile = response.json()

    if not profile.get("id"):
        raise ValueError(
            "Meta profile ID is missing."
        )

    return {
        "id": profile["id"],
        "email": profile.get("email"),
        "display_name": profile.get("name"),
    }


async def get_meta_permissions(access_token: str):
    params = {
        "access_token": access_token,
    }

    async with httpx.AsyncClient(timeout=20.0) as client:
        response = await client.get(
            f"{META_GRAPH_URL}/me/permissions",
            params=params,
        )

    if response.status_code != 200:
        raise ValueError(
            "Could not retrieve Meta app permissions."
        )

    result = response.json()

    return [
        permission["permission"]
        for permission in result.get("data", [])
        if permission.get("status") == "granted"
    ]
