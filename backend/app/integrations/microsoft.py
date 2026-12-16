import time
import uuid
import secrets
import hashlib
import base64

from urllib.parse import urlencode

import httpx
from app.core.config import settings


MICROSOFT_SCOPES = [
    "User.Read",
    "Directory.Read.All",
    "offline_access"
]

MICROSOFT_AUTH_BASE = (
    f"https://login.microsoftonline.com/"
    f"{settings.MICROSOFT_TENANT_ID}/oauth2/v2.0"
)

MICROSOFT_DEVICE_CODE_URL = f"{MICROSOFT_AUTH_BASE}/devicecode"
MICROSOFT_TOKEN_URL = f"{MICROSOFT_AUTH_BASE}/token"
MICROSOFT_GRAPH_ME_URL = "https://graph.microsoft.com/v1.0/me"

# Temporary device-code sessions.
# These are held in memory only until the OAuth flow finishes.
device_code_sessions = {}


async def start_device_code_flow(user_id: str):
    """Start a Microsoft Device Code Flow for an authenticated local user."""

    async with httpx.AsyncClient(timeout=20.0) as client:
        response = await client.post(
            MICROSOFT_DEVICE_CODE_URL,
            data={
                "client_id": settings.MICROSOFT_CLIENT_ID,
                "scope": MICROSOFT_SCOPES,
            },
        )

    data = response.json()

    if response.status_code != 200:
        raise ValueError(
            data.get("error_description", "Could not start Microsoft sign-in.")
        )

    flow_id = str(uuid.uuid4())
    expires_in = int(data.get("expires_in", 900))
    interval = int(data.get("interval", 5))

    device_code_sessions[flow_id] = {
        "user_id": user_id,
        "device_code": data["device_code"],
        "expires_at": time.monotonic() + expires_in,
        "interval": interval,
        "next_poll_at": 0,
    }

    return {
        "status": "waiting_for_user",
        "flow_id": flow_id,
        "verification_uri": data.get("verification_uri"),
        "user_code": data.get("user_code"),
        "message": data.get("message"),
        "expires_in": expires_in,
        "interval": interval,
    }


async def poll_device_code_flow(flow_id: str, user_id: str):
    """Poll Microsoft and return profile plus tokens for backend persistence."""

    session = device_code_sessions.get(flow_id)

    if not session:
        raise ValueError("This Microsoft sign-in flow does not exist or has expired.")

    # Ensure only the local user who started the flow can poll it.
    if session["user_id"] != user_id:
        raise ValueError("You are not authorised to use this sign-in flow.")

    if time.monotonic() >= session["expires_at"]:
        device_code_sessions.pop(flow_id, None)
        raise ValueError("The Microsoft sign-in code has expired. Start again.")

    now = time.monotonic()

    if now < session["next_poll_at"]:
        return {
            "status": "waiting_for_user",
            "message": "Waiting for Microsoft sign-in. Please try again shortly.",
        }

    session["next_poll_at"] = now + session["interval"]

    async with httpx.AsyncClient(timeout=20.0) as client:
        token_response = await client.post(
            MICROSOFT_TOKEN_URL,
            data={
                "grant_type": (
                    "urn:ietf:params:oauth:grant-type:device_code"
                ),
                "client_id": settings.MICROSOFT_CLIENT_ID,
                "device_code": session["device_code"],
            },
        )

        token_data = token_response.json()

        if token_response.status_code != 200:
            error = token_data.get("error")

            if error == "authorization_pending":
                return {
                    "status": "waiting_for_user",
                    "message": "Waiting for you to complete Microsoft sign-in.",
                }

            if error == "slow_down":
                session["interval"] += 5
                return {
                    "status": "waiting_for_user",
                    "message": "Microsoft requested slower polling. Please wait.",
                }

            if error in {
                "authorization_declined",
                "expired_token",
                "bad_verification_code",
                "invalid_grant",
            }:
                device_code_sessions.pop(flow_id, None)
                raise ValueError(
                    token_data.get(
                        "error_description",
                        "Microsoft sign-in was cancelled or expired.",
                    )
                )

            raise ValueError(
                token_data.get(
                    "error_description",
                    "Microsoft token authentication failed.",
                )
            )

        access_token = token_data.get("access_token")
        refresh_token = token_data.get("refresh_token")

        if not access_token:
            device_code_sessions.pop(flow_id, None)
            raise ValueError("Microsoft did not return an access token.")

        if not refresh_token:
            device_code_sessions.pop(flow_id, None)
            raise ValueError(
                "Microsoft did not return a refresh token. "
                "Check that offline_access is included in the requested scopes."
            )

        graph_response = await client.get(
            MICROSOFT_GRAPH_ME_URL,
            headers={"Authorization": f"Bearer {access_token}"},
        )

    if graph_response.status_code != 200:
        device_code_sessions.pop(flow_id, None)
        raise ValueError("Could not retrieve the Microsoft account profile.")

    profile_data = graph_response.json()

    profile = {
        "id": profile_data.get("id"),
        "display_name": profile_data.get("displayName"),
        "given_name": profile_data.get("givenName"),
        "surname": profile_data.get("surname"),
        "email": (
            profile_data.get("mail")
            or profile_data.get("userPrincipalName")
        ),
    }

    if not profile["id"]:
        device_code_sessions.pop(flow_id, None)
        raise ValueError("Microsoft did not return a valid account ID.")

    # Remove the temporary flow after successful authentication.
    device_code_sessions.pop(flow_id, None)

    # Tokens are returned internally to the backend route.
    # The route must encrypt and save them, then remove them from its response.
    return {
        "status": "authenticated",
        "message": "Microsoft authentication successful.",
        "profile": profile,
        "_tokens": {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "expires_in": token_data.get("expires_in"),
            "scope": token_data.get("scope", MICROSOFT_SCOPES),
        },
    }

async def refresh_microsoft_tokens(refresh_token: str):
    """
    Exchange an existing Microsoft refresh token for new tokens.
    Returns tokens to the backend only; the API route must never
    expose them in its response.
    """
    if not refresh_token:
        raise ValueError("Microsoft refresh token is missing.")

    async with httpx.AsyncClient(timeout=20.0) as client:
        response = await client.post(
            MICROSOFT_TOKEN_URL,
            data={
                "client_id": settings.MICROSOFT_CLIENT_ID,
                "client_secret": settings.MICROSOFT_CLIENT_SECRET,
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "scope": " ".join(MICROSOFT_SCOPES),
            },
        )

    data = response.json()

    if response.status_code != 200:
        error = data.get("error")
        if error == "invalid_grant":
            raise ValueError(
                "Microsoft refresh token is invalid or expired. "
                "The user needs to reconnect their Microsoft account."
            )

        raise ValueError(
            data.get(
                "error_description",
                "Microsoft token refresh failed."
            )
        )

    new_access_token = data.get("access_token")
    new_refresh_token = data.get("refresh_token") or refresh_token

    if not new_access_token:
        raise ValueError("Microsoft did not return a new access token.")

    return {
        "access_token": new_access_token,
        "refresh_token": new_refresh_token,
        "expires_in": data.get("expires_in"),
        "scope": data.get("scope"),
    }


async def get_microsoft_profile(access_token: str):
    """Retrieve the authenticated Microsoft user's profile."""

    if not access_token:
        raise ValueError("Microsoft access token is missing.")

    async with httpx.AsyncClient(timeout=20.0) as client:
        response = await client.get(
            MICROSOFT_GRAPH_ME_URL,
            headers={
                "Authorization": f"Bearer {access_token}"
            },
        )

    if response.status_code == 401:
        raise ValueError(
            "Microsoft access token is expired or invalid. Refresh it and try again."
        )

    if response.status_code != 200:
        raise ValueError(
            "Microsoft Graph could not retrieve the account profile."
        )

    data = response.json()

    return {
        "id": data.get("id"),
        "display_name": data.get("displayName"),
        "given_name": data.get("givenName"),
        "surname": data.get("surname"),
        "email": data.get("mail") or data.get("userPrincipalName"),
    }


def get_microsoft_app_discovery_capabilities(
    account_type: str = "unknown",
    has_required_graph_permissions: bool = False
):
    """
    Describe Microsoft third-party application discovery support.
    """

    is_work_school = account_type == "work_school"

    automatic_discovery = (
        is_work_school and has_required_graph_permissions
    )

    return {
        "provider": "Microsoft",
        "account_type": account_type,
        "automatic_discovery_available": automatic_discovery,
        "complete_application_list_available": False,
        "permission_details_available": automatic_discovery,
        "upload_required": not automatic_discovery,
        "supported_upload_formats": ["json", "csv"],
        "required_graph_permissions": [
            "Directory.Read.All"
        ],
        "message": (
            "Microsoft Graph can expose delegated permission "
            "grants for eligible work or school accounts when "
            "the required permissions and administrative access "
            "are available. It does not guarantee a complete list "
            "of every connected application."
            if is_work_school
            else
            "Automatic discovery is not available for this "
            "account type. Upload your Microsoft account "
            "connected-application information instead."
        )
    }


async def get_microsoft_delegated_permission_grants(access_token: str):
    """Retrieve delegated permission grants for a Microsoft work/school account."""

    if not access_token:
        raise ValueError("Microsoft access token is missing.")

    url = (
        "https://graph.microsoft.com/v1.0/"
        "me/oauth2PermissionGrants"
    )

    headers = {
        "Authorization": f"Bearer {access_token}"
    }

    grants = []

    async with httpx.AsyncClient(timeout=30.0) as client:
        while url:
            response = await client.get(url, headers=headers)

            if response.status_code == 401:
                raise ValueError(
                    "Microsoft access token is expired or invalid."
                )

            if response.status_code == 403:
                raise ValueError(
                    "Microsoft Graph permission denied. "
                    "Directory.Read.All and an eligible "
                    "Microsoft Entra role are required."
                )

            if response.status_code == 400:
                raise ValueError(
                    "This Microsoft account may not support "
                    "delegated permission grant discovery."
                )

            if response.status_code != 200:
                raise ValueError(
                    f"Microsoft Graph request failed: "
                    f"HTTP {response.status_code}"
                )

            data = response.json()

            for item in data.get("value", []):
                grants.append({
                    "client_id": item.get("clientId"),
                    "resource_id": item.get("resourceId"),
                    "consent_type": item.get("consentType"),
                    "principal_id": item.get("principalId"),
                    "permissions": item.get("scope", "").split()
                })

            url = data.get("@odata.nextLink")

    return {
        "provider": "Microsoft",
        "source": "Microsoft Graph",
        "grants_found": len(grants),
        "applications": grants,
        "complete_application_list": False
    }


# --------------------------------------------------
# Microsoft Browser Redirect OAuth Flow with PKCE
# --------------------------------------------------

MICROSOFT_AUTH_URL = f"{MICROSOFT_AUTH_BASE}/authorize"

_pending_microsoft_states = {}

MICROSOFT_STATE_LIFETIME_SECONDS = 600


def create_microsoft_authorization(user_id: str, supabase_access_token: str):
    """Create a Microsoft authorization URL using PKCE."""

    if not settings.MICROSOFT_REDIRECT_URI:
        raise ValueError("Microsoft redirect URI is not configured.")

    state = secrets.token_urlsafe(32)
    code_verifier = secrets.token_urlsafe(64)

    code_challenge = base64.urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode("ascii")).digest()
    ).rstrip(b"=").decode("ascii")

    _pending_microsoft_states[state] = {
        "user_id": user_id,
        "supabase_access_token": supabase_access_token,
        "code_verifier": code_verifier,
        "expires_at": time.monotonic() + MICROSOFT_STATE_LIFETIME_SECONDS,
    }

    params = {
        "client_id": settings.MICROSOFT_CLIENT_ID,
        "response_type": "code",
        "redirect_uri": settings.MICROSOFT_REDIRECT_URI,
        "response_mode": "query",
        "scope": " ".join(MICROSOFT_SCOPES),
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }

    return {
        "authorization_url": f"{MICROSOFT_AUTH_URL}?{urlencode(params)}",
        "state": state,
    }


def consume_microsoft_state(state: str):
    """Validate and consume a one-time Microsoft OAuth state."""

    if not state:
        raise ValueError("Microsoft OAuth state is missing.")

    state_data = _pending_microsoft_states.pop(state, None)

    if not state_data:
        raise ValueError("Invalid or already-used Microsoft OAuth state.")

    if time.monotonic() > state_data["expires_at"]:
        raise ValueError("Microsoft OAuth state has expired. Please reconnect.")

    return state_data


async def exchange_microsoft_authorization_code(
    code: str,
    code_verifier: str,
):
    """Exchange Microsoft's authorization code using PKCE."""

    if not code or not code_verifier:
        raise ValueError("Microsoft authorization code or PKCE verifier is missing.")

    data = {
        "client_id": settings.MICROSOFT_CLIENT_ID,
        "client_secret": settings.MICROSOFT_CLIENT_SECRET,
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": settings.MICROSOFT_REDIRECT_URI,
        "scope": " ".join(MICROSOFT_SCOPES),
        "code_verifier": code_verifier,
    }

    async with httpx.AsyncClient(timeout=20.0) as client:
        response = await client.post(
            MICROSOFT_TOKEN_URL,
            data=data,
        )

    tokens = response.json()

    if response.status_code != 200:
        raise ValueError(
            tokens.get(
                "error_description",
                "Microsoft authorization code exchange failed."
            )
        )

    if not tokens.get("access_token"):
        raise ValueError("Microsoft did not return an access token.")

    if not tokens.get("refresh_token"):
        raise ValueError(
            "Microsoft did not return a refresh token. "
            "Check the offline_access scope."
        )

    return tokens
