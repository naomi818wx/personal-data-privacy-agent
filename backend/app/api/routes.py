import json
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, File, Form, UploadFile
from pydantic import BaseModel

from app.core.config import settings
from app.core.database import get_supabase_client
from app.core.token_encryption import encrypt_token, decrypt_token
from app.integrations.microsoft import refresh_microsoft_tokens, get_microsoft_profile
from app.schemas.common import HomeResponse, SystemStatusResponse
from app.api.auth import get_current_user
from app.integrations.microsoft import (
    start_device_code_flow,
    poll_device_code_flow,
    create_microsoft_authorization,
    consume_microsoft_state,
    exchange_microsoft_authorization_code,
)
from app.integrations.google import (
    create_google_authorization,
    consume_google_state,
    exchange_google_code,
    get_google_profile,
    refresh_google_tokens,
)
from app.integrations.facebook import (
    create_meta_authorization,
    consume_meta_state,
    exchange_meta_code,
    exchange_meta_long_lived_token,
    get_meta_profile,
    get_meta_permissions,
)

router = APIRouter()

# Existing Microsoft provider record in Supabase.
MICROSOFT_PROVIDER_ACCOUNT_ID = (
    "42c2a191-c58f-418b-9d7c-43ce5c90418a"
)

GOOGLE_PROVIDER_ACCOUNT_ID = (
    "9861dcc2-ef5c-4f09-9c33-0653d9a548c7"
)

FACEBOOK_PROVIDER_ACCOUNT_ID = (
    "6039b211-0ce6-4fc7-bb0b-d3d4a84979d6"
)

class CRUDTestCredentials(BaseModel):
    email: str
    password: str


@router.get("/", response_model=HomeResponse)
def home():
    return HomeResponse(
        message="Personal Data Privacy Agent API is running",
        status="success",
        version=settings.APP_VERSION
    )


@router.get("/system-status", response_model=SystemStatusResponse)
def system_status():
    return SystemStatusResponse(
        status="operational",
        message="Personal Data Privacy Agent backend is running successfully"
    )


@router.get("/database-status")
def database_status():
    try:
        supabase = get_supabase_client()

        result = (
            supabase.table("connected_account")
            .select("account_id")
            .limit(1)
            .execute()
        )

        return {
            "status": "connected",
            "message": "Supabase database query executed successfully",
            "visible_records": len(result.data)
        }

    except Exception as error:
        print("SUPABASE CONNECTION ERROR:", repr(error))

        raise HTTPException(
            status_code=503,
            detail="Database query failed. Check the backend terminal."
        )


@router.post("/database/crud-test")
def database_crud_test(credentials: CRUDTestCredentials):
    try:
        supabase = get_supabase_client()

        auth_response = supabase.auth.sign_in_with_password({
            "email": credentials.email,
            "password": credentials.password
        })

        if not auth_response.session:
            raise Exception("Authentication failed")

        access_token = auth_response.session.access_token
        user_id = str(auth_response.user.id)
        user_email = auth_response.user.email

        supabase.postgrest.auth(access_token)

        existing = (
            supabase.table("users")
            .select("user_id, email")
            .eq("user_id", user_id)
            .execute()
        )

        if not existing.data:
            supabase.table("users").insert({
                "user_id": user_id,
                "email": user_email
            }).execute()

            insert_status = "success"
        else:
            insert_status = "already_exists"

        read_result = (
            supabase.table("users")
            .select("user_id, email")
            .eq("user_id", user_id)
            .execute()
        )

        if not read_result.data:
            raise Exception("Profile read failed")

        supabase.table("users").update({
            "email": user_email
        }).eq("user_id", user_id).execute()

        verify_result = (
            supabase.table("users")
            .select("user_id, email")
            .eq("user_id", user_id)
            .execute()
        )

        if not verify_result.data:
            raise Exception("Profile update verification failed")

        return {
            "status": "success",
            "message": "Authenticated Supabase CRUD test completed",
            "authentication": "success",
            "insert": insert_status,
            "read": "success",
            "update": "success",
            "user_id": user_id,
            "email": user_email
        }

    except Exception as error:
        print("AUTHENTICATED CRUD TEST ERROR:", repr(error))

        raise HTTPException(
            status_code=500,
            detail="Authenticated CRUD test failed. Check backend terminal."
        )


@router.post("/oauth/microsoft/device-code")
async def microsoft_device_code(
    current_user: dict = Depends(get_current_user)
):
    try:
        return await start_device_code_flow(
            user_id=current_user["user_id"]
        )

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    except Exception as error:
        print("MICROSOFT DEVICE CODE ERROR:", repr(error))

        raise HTTPException(
            status_code=502,
            detail="Could not start Microsoft authentication."
        )


@router.post("/oauth/microsoft/device-code/{flow_id}/poll")
async def microsoft_device_code_poll(
    flow_id: str,
    current_user: dict = Depends(get_current_user)
):
    try:
        # Authenticate this request using the local user's JWT.
        supabase = get_supabase_client()
        supabase.postgrest.auth(current_user["access_token"])

        # Poll Microsoft and verify that this local user owns the flow.
        microsoft_result = await poll_device_code_flow(
            flow_id=flow_id,
            user_id=current_user["user_id"]
        )

        # Microsoft has not finished authenticating yet.
        if microsoft_result["status"] != "authenticated":
            return microsoft_result

        profile = microsoft_result["profile"]
        tokens = microsoft_result["_tokens"]

        # Encrypt Microsoft tokens before database storage.
        encrypted_access_token = encrypt_token(
            tokens["access_token"]
        )

        encrypted_refresh_token = encrypt_token(
            tokens["refresh_token"]
        )

        expires_in = int(tokens.get("expires_in") or 3600)

        token_expires_at = (
            datetime.now(timezone.utc)
            + timedelta(seconds=expires_in)
        ).isoformat()

        granted_scopes = (
            tokens.get("scope", "")
            .split()
        )

        user_id = current_user["user_id"]

        # Find an existing connection for this user and provider.
        existing = (
            supabase.table("connected_account")
            .select("account_id")
            .eq("user_id", user_id)
            .eq(
                "provider_account_id",
                MICROSOFT_PROVIDER_ACCOUNT_ID
            )
            .execute()
        )

        account_data = {
            "user_id": user_id,
            "provider_account_id": MICROSOFT_PROVIDER_ACCOUNT_ID,
            "provider": "Microsoft",
            "connection_status": "active",
            "provider_user_id": profile["id"],
            "email": profile["email"],
            "display_name": profile["display_name"],
            "encrypted_access_token": encrypted_access_token,
            "encrypted_refresh_token": encrypted_refresh_token,
            "token_expires_at": token_expires_at,
            "granted_scopes": granted_scopes,
        }

        if existing.data:
            account_id = existing.data[0]["account_id"]

            supabase.table("connected_account").update(
                account_data
            ).eq("account_id", account_id).execute()

            database_action = "updated"

        else:
            insert_result = (
                supabase.table("connected_account")
                .insert(account_data)
                .execute()
            )

            if not insert_result.data:
                raise Exception(
                    "Microsoft connection could not be saved."
                )

            account_id = insert_result.data[0]["account_id"]
            database_action = "created"

        # Never return Microsoft access or refresh tokens to the client.
        return {
            "status": "connected",
            "message": "Microsoft account connected successfully.",
            "database_action": database_action,
            "account": {
                "account_id": account_id,
                "provider": "Microsoft",
                "provider_user_id": profile["id"],
                "email": profile["email"],
                "display_name": profile["display_name"],
                "connection_status": "active",
                "token_expires_at": token_expires_at,
                "granted_scopes": granted_scopes,
                "tokens_encrypted": True
            }
        }

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    except Exception as error:
        print("MICROSOFT CONNECTION ERROR:", repr(error))

        raise HTTPException(
            status_code=500,
            detail="Microsoft account connection failed. Check the backend terminal."
        )

@router.get("/oauth/microsoft/verify-encryption")
def verify_microsoft_encryption(
    current_user: dict = Depends(get_current_user)
):
    try:
        supabase = get_supabase_client()
        supabase.postgrest.auth(current_user["access_token"])

        result = (
            supabase.table("connected_account")
            .select(
                "account_id, provider, encrypted_access_token, "
                "encrypted_refresh_token"
            )
            .eq("user_id", current_user["user_id"])
            .eq("provider", "Microsoft")
            .eq("connection_status", "active")
            .limit(1)
            .execute()
        )

        if not result.data:
            raise HTTPException(
                status_code=404,
                detail="No active Microsoft connection found."
            )

        account = result.data[0]

        if not account.get("encrypted_access_token"):
            raise ValueError("Encrypted access token is missing.")

        if not account.get("encrypted_refresh_token"):
            raise ValueError("Encrypted refresh token is missing.")

        # Decrypt both tokens internally.
        access_token = decrypt_token(
            account["encrypted_access_token"]
        )

        refresh_token = decrypt_token(
            account["encrypted_refresh_token"]
        )

        # Check that both decrypted values are non-empty.
        access_valid = bool(access_token)
        refresh_valid = bool(refresh_token)

        return {
            "status": "success",
            "message": "Microsoft token encryption verification completed.",
            "account_id": account["account_id"],
            "provider": account["provider"],
            "encryption": {
                "algorithm": "AES-256-GCM",
                "access_token_decryption": (
                    "success" if access_valid else "failed"
                ),
                "refresh_token_decryption": (
                    "success" if refresh_valid else "failed"
                ),
                "both_tokens_verified": (
                    access_valid and refresh_valid
                )
            }
        }

    except HTTPException:
        raise

    except Exception as error:
        print("MICROSOFT ENCRYPTION VERIFICATION ERROR:", repr(error))

        raise HTTPException(
            status_code=500,
            detail="Microsoft token decryption verification failed."
        )


@router.post("/oauth/microsoft/refresh")
async def refresh_microsoft_connection(
    current_user: dict = Depends(get_current_user)
):
    try:
        supabase = get_supabase_client()
        supabase.postgrest.auth(current_user["access_token"])

        # Retrieve the user's existing Microsoft connection.
        result = (
            supabase.table("connected_account")
            .select(
                "account_id, encrypted_refresh_token, granted_scopes"
            )
            .eq("user_id", current_user["user_id"])
            .eq("provider", "Microsoft")
            .eq("connection_status", "active")
            .limit(1)
            .execute()
        )

        if not result.data:
            raise HTTPException(
                status_code=404,
                detail="No active Microsoft connection was found."
            )

        account = result.data[0]

        encrypted_refresh_token = account.get(
            "encrypted_refresh_token"
        )

        if not encrypted_refresh_token:
            raise HTTPException(
                status_code=400,
                detail="Microsoft refresh token is missing."
            )

        # Decrypt the existing refresh token.
        old_refresh_token = decrypt_token(encrypted_refresh_token)

        # Ask Microsoft for new tokens.
        tokens = await refresh_microsoft_tokens(old_refresh_token)

        # Encrypt the new tokens before database storage.
        encrypted_access_token = encrypt_token(
            tokens["access_token"]
        )
        encrypted_refresh_token = encrypt_token(
            tokens["refresh_token"]
        )

        expires_in = int(tokens.get("expires_in") or 3600)
        token_expires_at = (
            datetime.now(timezone.utc)
            + timedelta(seconds=expires_in)
        ).isoformat()

        # Preserve existing scopes if Microsoft does not return them.
        returned_scope = tokens.get("scope")
        if returned_scope:
            granted_scopes = returned_scope.split()
        else:
            granted_scopes = account.get("granted_scopes") or []

        # Update the existing connected account.
        update_result = (
            supabase.table("connected_account")
            .update({
                "encrypted_access_token": encrypted_access_token,
                "encrypted_refresh_token": encrypted_refresh_token,
                "token_expires_at": token_expires_at,
                "granted_scopes": granted_scopes,
                "connection_status": "active",
            })
            .eq("account_id", account["account_id"])
            .eq("user_id", current_user["user_id"])
            .execute()
        )

        if not update_result.data:
            raise HTTPException(
                status_code=500,
                detail="Microsoft tokens were refreshed but the database update could not be confirmed."
            )

        return {
            "status": "success",
            "message": "Microsoft tokens refreshed and stored securely.",
            "provider": "Microsoft",
            "account_id": account["account_id"],
            "token_expires_at": token_expires_at,
            "tokens_encrypted": True,
            "tokens_returned": False,
        }

    except HTTPException:
        raise

    except ValueError as error:
        message = str(error)

        if "reconnect" in message.lower():
            raise HTTPException(
                status_code=401,
                detail=message
            )

        print("MICROSOFT TOKEN REFRESH ERROR:", repr(error))
        raise HTTPException(
            status_code=400,
            detail="Microsoft token refresh could not be completed."
        )

    except Exception as error:
        print("MICROSOFT TOKEN REFRESH ERROR:", repr(error))
        raise HTTPException(
            status_code=500,
            detail="An error occurred while refreshing Microsoft tokens."
        )


# --------------------------------------------------
# Microsoft Browser Redirect OAuth Login
# --------------------------------------------------

@router.get("/oauth/microsoft/login")
def microsoft_login(
    current_user: dict = Depends(get_current_user)
):
    try:
        result = create_microsoft_authorization(
            user_id=current_user["user_id"],
            supabase_access_token=current_user["access_token"],
        )

        return {
            "status": "success",
            "provider": "Microsoft",
            "authorization_url": result["authorization_url"],
            "message": "Open the authorization URL to connect your Microsoft account."
        }

    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))

    except Exception as error:
        print("MICROSOFT LOGIN ERROR:", repr(error))
        raise HTTPException(
            status_code=500,
            detail="Could not start Microsoft authentication."
        )


# --------------------------------------------------
# Microsoft Browser Redirect OAuth Callback
# --------------------------------------------------

@router.get("/oauth/microsoft/callback")
async def microsoft_callback(
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
):
    try:
        if not state:
            raise HTTPException(
                status_code=400,
                detail="Microsoft OAuth state is missing."
            )

        # Validate and consume the one-time OAuth state.
        state_data = consume_microsoft_state(state)

        if error:
            raise HTTPException(
                status_code=400,
                detail=f"Microsoft authorization was not completed: {error}"
            )

        if not code:
            raise HTTPException(
                status_code=400,
                detail="Microsoft authorization code is missing."
            )

        # Exchange authorization code using PKCE.
        tokens = await exchange_microsoft_authorization_code(
            code=code,
            code_verifier=state_data["code_verifier"],
        )

        # Retrieve Microsoft profile.
        profile = await get_microsoft_profile(
            tokens["access_token"]
        )

        # Encrypt tokens before database storage.
        encrypted_access_token = encrypt_token(
            tokens["access_token"]
        )

        encrypted_refresh_token = encrypt_token(
            tokens["refresh_token"]
        )

        expires_in = int(tokens.get("expires_in") or 3600)

        token_expires_at = (
            datetime.now(timezone.utc)
            + timedelta(seconds=expires_in)
        ).isoformat()

        granted_scopes = tokens.get("scope", "").split()

        user_id = state_data["user_id"]

        # Authenticate Supabase using the original user's JWT.
        supabase = get_supabase_client()
        supabase.postgrest.auth(
            state_data["supabase_access_token"]
        )

        # Find an existing Microsoft connection.
        existing = (
            supabase.table("connected_account")
            .select("account_id")
            .eq("user_id", user_id)
            .eq(
                "provider_account_id",
                MICROSOFT_PROVIDER_ACCOUNT_ID
            )
            .execute()
        )

        account_data = {
            "user_id": user_id,
            "provider_account_id": MICROSOFT_PROVIDER_ACCOUNT_ID,
            "provider": "Microsoft",
            "connection_status": "active",
            "provider_user_id": profile["id"],
            "email": profile["email"],
            "display_name": profile["display_name"],
            "encrypted_access_token": encrypted_access_token,
            "encrypted_refresh_token": encrypted_refresh_token,
            "token_expires_at": token_expires_at,
            "granted_scopes": granted_scopes,
        }

        if existing.data:
            account_id = existing.data[0]["account_id"]

            supabase.table("connected_account").update(
                account_data
            ).eq("account_id", account_id).execute()

            database_action = "updated"

        else:
            insert_result = (
                supabase.table("connected_account")
                .insert(account_data)
                .execute()
            )

            if not insert_result.data:
                raise Exception(
                    "Microsoft connection could not be saved."
                )

            account_id = insert_result.data[0]["account_id"]
            database_action = "created"

        # Never return OAuth tokens to the browser.
        return {
            "status": "connected",
            "message": "Microsoft account connected successfully.",
            "database_action": database_action,
            "account": {
                "account_id": account_id,
                "provider": "Microsoft",
                "provider_user_id": profile["id"],
                "email": profile["email"],
                "display_name": profile["display_name"],
                "connection_status": "active",
                "token_expires_at": token_expires_at,
                "granted_scopes": granted_scopes,
                "tokens_encrypted": True
            }
        }

    except HTTPException:
        raise

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except Exception as error:
        print("MICROSOFT CALLBACK ERROR:", repr(error))
        raise HTTPException(
            status_code=500,
            detail="Microsoft account connection failed."
        )


@router.get("/oauth/microsoft/profile")
async def get_connected_microsoft_profile(
    current_user: dict = Depends(get_current_user)
):
    try:
        supabase = get_supabase_client()
        supabase.postgrest.auth(current_user["access_token"])

        result = (
            supabase.table("connected_account")
            .select("account_id, encrypted_access_token")
            .eq("user_id", current_user["user_id"])
            .eq("provider", "Microsoft")
            .eq("connection_status", "active")
            .limit(1)
            .execute()
        )

        if not result.data:
            raise HTTPException(
                status_code=404,
                detail="No active Microsoft connection was found."
            )

        account = result.data[0]

        encrypted_token = account.get("encrypted_access_token")

        if not encrypted_token:
            raise HTTPException(
                status_code=400,
                detail="Microsoft access token is missing."
            )

        access_token = decrypt_token(encrypted_token)

        profile = await get_microsoft_profile(access_token)

        return {
            "status": "success",
            "provider": "Microsoft",
            "account_id": account["account_id"],
            "profile": profile
        }

    except HTTPException:
        raise

    except ValueError as error:
        print("MICROSOFT PROFILE ERROR:", repr(error))
        raise HTTPException(
            status_code=401,
            detail="Could not retrieve Microsoft profile. Token may need refreshing or reauthorization."
        )

    except Exception as error:
        print("MICROSOFT PROFILE ERROR:", repr(error))
        raise HTTPException(
            status_code=500,
            detail="An error occurred while retrieving the Microsoft profile."
        )


@router.get("/oauth/connections")
def get_connected_accounts(
    current_user: dict = Depends(get_current_user)
):
    try:
        supabase = get_supabase_client()
        supabase.postgrest.auth(current_user["access_token"])

        result = (
            supabase.table("connected_account")
            .select(
                "account_id, provider, connection_status, "
                "email, display_name, granted_scopes, token_expires_at"
            )
            .eq("user_id", current_user["user_id"])
            .execute()
        )

        return {
            "status": "success",
            "total": len(result.data or []),
            "connections": result.data or []
        }

    except Exception as error:
        print("CONNECTED ACCOUNTS ERROR:", repr(error))
        raise HTTPException(
            status_code=500,
            detail="Could not retrieve connected accounts."
        )


@router.delete("/oauth/microsoft/disconnect")
def disconnect_microsoft_account(
    current_user: dict = Depends(get_current_user)
):
    try:
        supabase = get_supabase_client()
        supabase.postgrest.auth(current_user["access_token"])

        result = (
            supabase.table("connected_account")
            .update({
                "connection_status": "disconnected",
                "encrypted_access_token": "",
                "encrypted_refresh_token": "",
            })
            .eq("user_id", current_user["user_id"])
            .eq("provider", "Microsoft")
            .eq("connection_status", "active")
            .execute()
        )

        if not result.data:
            raise HTTPException(
                status_code=404,
                detail="No active Microsoft connection was found."
            )

        return {
            "status": "success",
            "message": "Microsoft account disconnected successfully.",
            "provider": "Microsoft",
            "tokens_cleared": True
        }

    except HTTPException:
        raise

    except Exception as error:
        print("MICROSOFT DISCONNECT ERROR:", repr(error))
        raise HTTPException(
            status_code=500,
            detail="Could not disconnect Microsoft account."
        )

@router.get("/oauth/microsoft/discovery-capabilities")
async def microsoft_discovery_capabilities(
    current_user=Depends(get_current_user)
):
    from app.integrations.microsoft import (
        get_microsoft_app_discovery_capabilities
    )

    return get_microsoft_app_discovery_capabilities(
        account_type="unknown",
        has_required_graph_permissions=False
    )

# --------------------------------------------------
# Facebook OAuth login
# --------------------------------------------------

@router.get("/oauth/facebook/login")
def facebook_login(
    current_user: dict = Depends(get_current_user)
):
    try:
        result = create_meta_authorization(
            user_id=current_user["user_id"],
            supabase_access_token=current_user["access_token"],
        )

        return {
            "status": "success",
            "provider": "Facebook",
            "authorization_url": result["authorization_url"],
            "message": (
                "Open the authorization URL to connect "
                "your Facebook account."
            )
        }

    except ValueError as error:
        print("FACEBOOK LOGIN VALIDATION ERROR:", repr(error))
        raise HTTPException(
            status_code=400,
            detail="Could not start Facebook authentication."
        )

    except Exception as error:
        print("FACEBOOK LOGIN ERROR:", repr(error))
        raise HTTPException(
            status_code=500,
            detail="Could not start Facebook authentication."
        )


# --------------------------------------------------
# Facebook OAuth callback
# --------------------------------------------------

@router.get("/oauth/facebook/callback")
async def facebook_callback(
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
):
    try:
        if not state:
            raise HTTPException(
                status_code=400,
                detail="Facebook OAuth state is missing."
            )

        # Validate and consume the one-time state.
        state_data = consume_meta_state(state)

        if error:
            raise HTTPException(
                status_code=400,
                detail="Facebook authorization was not completed."
            )

        if not code:
            raise HTTPException(
                status_code=400,
                detail="Facebook authorization code is missing."
            )

        # Exchange authorization code for short-lived token.
        tokens = await exchange_meta_code(code)

        # Exchange for long-lived Facebook access token.
        long_lived_tokens = await exchange_meta_long_lived_token(
            tokens["access_token"]
        )

        access_token = long_lived_tokens["access_token"]

        # Retrieve Facebook profile and granted permissions.
        profile = await get_meta_profile(access_token)

        granted_scopes = await get_meta_permissions(access_token)

        # Authenticate Supabase database operations
        # using the original user's JWT.
        supabase = get_supabase_client()
        supabase.postgrest.auth(
            state_data["supabase_access_token"]
        )

        # Encrypt access token before database storage.
        encrypted_access_token = encrypt_token(access_token)

        expires_in = long_lived_tokens.get("expires_in")

        token_expires_at = None

        if expires_in:
            token_expires_at = (
                datetime.now(timezone.utc)
                + timedelta(seconds=int(expires_in))
            ).isoformat()

        user_id = state_data["user_id"]

        # Check whether this user already connected Facebook.
        existing = (
            supabase.table("connected_account")
            .select("account_id")
            .eq("user_id", user_id)
            .eq(
                "provider_account_id",
                FACEBOOK_PROVIDER_ACCOUNT_ID
            )
            .execute()
        )

        account_data = {
            "user_id": user_id,
            "provider_account_id": FACEBOOK_PROVIDER_ACCOUNT_ID,
            "provider": "Facebook",
            "connection_status": "active",
            "provider_user_id": profile["id"],
            "email": profile["email"],
            "display_name": profile["display_name"],
            "encrypted_access_token": encrypted_access_token,
            "encrypted_refresh_token": None,
            "token_expires_at": token_expires_at,
            "granted_scopes": granted_scopes,
        }

        if existing.data:
            account_id = existing.data[0]["account_id"]

            (
                supabase.table("connected_account")
                .update(account_data)
                .eq("account_id", account_id)
                .execute()
            )

            database_action = "updated"

        else:
            insert_result = (
                supabase.table("connected_account")
                .insert(account_data)
                .execute()
            )

            if not insert_result.data:
                raise Exception(
                    "Facebook connection could not be saved."
                )

            account_id = insert_result.data[0]["account_id"]
            database_action = "created"

        # Never return OAuth tokens to the browser.
        return {
            "status": "connected",
            "message": "Facebook account connected successfully.",
            "database_action": database_action,
            "account": {
                "account_id": account_id,
                "provider": "Facebook",
                "provider_user_id": profile["id"],
                "email": profile["email"],
                "display_name": profile["display_name"],
                "connection_status": "active",
                "token_expires_at": token_expires_at,
                "granted_scopes": granted_scopes,
                "tokens_encrypted": True,
            }
        }

    except HTTPException:
        raise

    except ValueError as error:
        print("FACEBOOK CALLBACK VALIDATION ERROR:", repr(error))
        raise HTTPException(
            status_code=400,
            detail="Facebook authentication could not be completed."
        )

    except Exception as error:
        print("FACEBOOK CALLBACK ERROR:", repr(error))
        raise HTTPException(
            status_code=500,
            detail="Facebook account connection failed. Check the backend terminal."
        )


# --------------------------------------------------
# Retrieve connected Facebook profile
# --------------------------------------------------

@router.get("/oauth/facebook/profile")
async def get_connected_facebook_profile(
    current_user: dict = Depends(get_current_user)
):
    try:
        supabase = get_supabase_client()

        result = (
            supabase.table("connected_account")
            .select("*")
            .eq("user_id", current_user["user_id"])
            .eq(
                "provider_account_id",
                FACEBOOK_PROVIDER_ACCOUNT_ID
            )
            .eq("connection_status", "active")
            .execute()
        )

        if not result.data:
            raise HTTPException(
                status_code=404,
                detail="No connected Facebook account found."
            )

        account = result.data[0]

        access_token = decrypt_token(
            account["encrypted_access_token"]
        )

        profile = await get_meta_profile(access_token)

        return {
            "status": "success",
            "provider": "Facebook",
            "profile": profile
        }

    except HTTPException:
        raise

    except Exception as error:
        print("FACEBOOK PROFILE ERROR:", repr(error))
        raise HTTPException(
            status_code=500,
            detail="Could not retrieve Facebook profile."
        )


# --------------------------------------------------
# Retrieve Facebook app permissions
# --------------------------------------------------

@router.get("/oauth/facebook/permissions")
async def get_connected_facebook_permissions(
    current_user: dict = Depends(get_current_user)
):
    try:
        supabase = get_supabase_client()

        result = (
            supabase.table("connected_account")
            .select("*")
            .eq("user_id", current_user["user_id"])
            .eq(
                "provider_account_id",
                FACEBOOK_PROVIDER_ACCOUNT_ID
            )
            .eq("connection_status", "active")
            .execute()
        )

        if not result.data:
            raise HTTPException(
                status_code=404,
                detail="No connected Facebook account found."
            )

        account = result.data[0]

        access_token = decrypt_token(
            account["encrypted_access_token"]
        )

        permissions = await get_meta_permissions(access_token)

        return {
            "status": "success",
            "provider": "Facebook",
            "permissions": permissions,
            "permission_count": len(permissions),
            "note": (
                "These are permissions granted to Personal Data "
                "Privacy Agent, not a complete list of other "
                "third-party applications connected to Facebook."
            )
        }

    except HTTPException:
        raise

    except Exception as error:
        print("FACEBOOK PERMISSIONS ERROR:", repr(error))
        raise HTTPException(
            status_code=500,
            detail="Could not retrieve Facebook permissions."
        )


# --------------------------------------------------
# Disconnect Facebook account
# --------------------------------------------------

@router.delete("/oauth/facebook/disconnect")
async def disconnect_facebook_account(
    current_user: dict = Depends(get_current_user)
):
    try:
        supabase = get_supabase_client()

        result = (
            supabase.table("connected_account")
            .update({
                "connection_status": "disconnected",
                "encrypted_access_token": None,
                "encrypted_refresh_token": None,
                "token_expires_at": None,
            })
            .eq("user_id", current_user["user_id"])
            .eq(
                "provider_account_id",
                FACEBOOK_PROVIDER_ACCOUNT_ID
            )
            .execute()
        )

        if not result.data:
            raise HTTPException(
                status_code=404,
                detail="No Facebook account found to disconnect."
            )

        return {
            "status": "success",
            "provider": "Facebook",
            "message": (
                "Facebook account disconnected from "
                "Personal Data Privacy Agent."
            )
        }

    except HTTPException:
        raise

    except Exception as error:
        print("FACEBOOK DISCONNECT ERROR:", repr(error))
        raise HTTPException(
            status_code=500,
            detail="Could not disconnect Facebook account."
        )


# --------------------------------------------------
# Google OAuth login
# --------------------------------------------------

@router.get("/oauth/google/login")
def google_login(
    current_user: dict = Depends(get_current_user)
):
    try:
        result = create_google_authorization(
            user_id=current_user["user_id"],
            supabase_access_token=current_user["access_token"],
        )

        return {
            "status": "success",
            "provider": "Google",
            "authorization_url": result["authorization_url"],
            "message": "Open the authorization URL to connect your Google account."
        }

    except Exception as error:
        print("GOOGLE LOGIN ERROR:", repr(error))
        raise HTTPException(
            status_code=500,
            detail="Could not start Google authentication."
        )


# --------------------------------------------------
# Google OAuth callback
# --------------------------------------------------

@router.get("/oauth/google/callback")
async def google_callback(
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
):
    try:
        if not state:
            raise HTTPException(
                status_code=400,
                detail="Google OAuth state is missing."
            )

        # Validate and consume the one-time state.
        state_data = consume_google_state(state)

        if error:
            raise HTTPException(
                status_code=400,
                detail=f"Google authorization was not completed: {error}"
            )

        if not code:
            raise HTTPException(
                status_code=400,
                detail="Google authorization code is missing."
            )

        # Exchange authorization code for Google tokens.
        tokens = await exchange_google_code(code)

        # Retrieve Google profile.
        profile = await get_google_profile(
            tokens["access_token"]
        )

        # Google should return a refresh token because
        # offline access and consent were requested.
        refresh_token = tokens.get("refresh_token")

        if not refresh_token:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Google did not return a refresh token. "
                    "Please revoke this application's access in your "
                    "Google Account and reconnect."
                )
            )

        # Authenticate Supabase database operations
        # using the original local user's JWT.
        supabase = get_supabase_client()
        supabase.postgrest.auth(
            state_data["supabase_access_token"]
        )

        # Encrypt tokens before database storage.
        encrypted_access_token = encrypt_token(
            tokens["access_token"]
        )

        encrypted_refresh_token = encrypt_token(
            refresh_token
        )

        expires_in = int(tokens.get("expires_in") or 3600)

        token_expires_at = (
            datetime.now(timezone.utc)
            + timedelta(seconds=expires_in)
        ).isoformat()

        granted_scopes = (
            tokens.get("scope", "openid email profile").split()
        )

        user_id = state_data["user_id"]

        # Check whether this user already connected Google.
        existing = (
            supabase.table("connected_account")
            .select("account_id")
            .eq("user_id", user_id)
            .eq(
                "provider_account_id",
                GOOGLE_PROVIDER_ACCOUNT_ID
            )
            .execute()
        )

        account_data = {
            "user_id": user_id,
            "provider_account_id": GOOGLE_PROVIDER_ACCOUNT_ID,
            "provider": "Google",
            "connection_status": "active",
            "provider_user_id": profile["id"],
            "email": profile["email"],
            "display_name": profile["display_name"],
            "encrypted_access_token": encrypted_access_token,
            "encrypted_refresh_token": encrypted_refresh_token,
            "token_expires_at": token_expires_at,
            "granted_scopes": granted_scopes,
        }

        if existing.data:
            account_id = existing.data[0]["account_id"]

            supabase.table("connected_account").update(
                account_data
            ).eq("account_id", account_id).execute()

            database_action = "updated"

        else:
            insert_result = (
                supabase.table("connected_account")
                .insert(account_data)
                .execute()
            )

            if not insert_result.data:
                raise Exception(
                    "Google connection could not be saved."
                )

            account_id = insert_result.data[0]["account_id"]
            database_action = "created"

        # Never return OAuth tokens to the browser.
        return {
            "status": "connected",
            "message": "Google account connected successfully.",
            "database_action": database_action,
            "account": {
                "account_id": account_id,
                "provider": "Google",
                "provider_user_id": profile["id"],
                "email": profile["email"],
                "display_name": profile["display_name"],
                "connection_status": "active",
                "token_expires_at": token_expires_at,
                "granted_scopes": granted_scopes,
                "tokens_encrypted": True,
            }
        }

    except HTTPException:
        raise

    except ValueError as error:
        print("GOOGLE CALLBACK VALIDATION ERROR:", repr(error))
        raise HTTPException(
            status_code=400,
            detail="Google authentication could not be completed."
        )

    except Exception as error:
        print("GOOGLE CALLBACK ERROR:", repr(error))
        raise HTTPException(
            status_code=500,
            detail="Google account connection failed. Check the backend terminal."
        )


# --------------------------------------------------
# Retrieve connected Google profile
# --------------------------------------------------

@router.get("/oauth/google/profile")
async def get_connected_google_profile(
    current_user: dict = Depends(get_current_user)
):
    try:
        supabase = get_supabase_client()
        supabase.postgrest.auth(
            current_user["access_token"]
        )

        result = (
            supabase.table("connected_account")
            .select("account_id, encrypted_access_token")
            .eq("user_id", current_user["user_id"])
            .eq("provider", "Google")
            .eq("connection_status", "active")
            .limit(1)
            .execute()
        )

        if not result.data:
            raise HTTPException(
                status_code=404,
                detail="No active Google connection was found."
            )

        account = result.data[0]

        access_token = decrypt_token(
            account["encrypted_access_token"]
        )

        profile = await get_google_profile(access_token)

        return {
            "status": "success",
            "provider": "Google",
            "account_id": account["account_id"],
            "profile": profile
        }

    except HTTPException:
        raise

    except Exception as error:
        print("GOOGLE PROFILE ERROR:", repr(error))
        raise HTTPException(
            status_code=401,
            detail="Could not retrieve Google profile. Token may need refreshing or reauthorization."
        )


# --------------------------------------------------
# Refresh Google OAuth tokens
# --------------------------------------------------

@router.post("/oauth/google/refresh")
async def refresh_google_connection(
    current_user: dict = Depends(get_current_user)
):
    try:
        supabase = get_supabase_client()
        supabase.postgrest.auth(
            current_user["access_token"]
        )

        result = (
            supabase.table("connected_account")
            .select(
                "account_id, encrypted_refresh_token, granted_scopes"
            )
            .eq("user_id", current_user["user_id"])
            .eq("provider", "Google")
            .eq("connection_status", "active")
            .limit(1)
            .execute()
        )

        if not result.data:
            raise HTTPException(
                status_code=404,
                detail="No active Google connection was found."
            )

        account = result.data[0]

        encrypted_refresh_token = account.get(
            "encrypted_refresh_token"
        )

        if not encrypted_refresh_token:
            raise HTTPException(
                status_code=400,
                detail="Google refresh token is missing. Reconnect your account."
            )

        old_refresh_token = decrypt_token(
            encrypted_refresh_token
        )

        tokens = await refresh_google_tokens(
            old_refresh_token
        )

        encrypted_access_token = encrypt_token(
            tokens["access_token"]
        )

        # Google may not return a replacement refresh token.
        new_refresh_token = tokens.get(
            "refresh_token",
            old_refresh_token
        )

        encrypted_new_refresh_token = encrypt_token(
            new_refresh_token
        )

        expires_in = int(tokens.get("expires_in") or 3600)

        token_expires_at = (
            datetime.now(timezone.utc)
            + timedelta(seconds=expires_in)
        ).isoformat()

        returned_scope = tokens.get("scope")

        granted_scopes = (
            returned_scope.split()
            if returned_scope
            else account.get("granted_scopes") or []
        )

        update_result = (
            supabase.table("connected_account")
            .update({
                "encrypted_access_token": encrypted_access_token,
                "encrypted_refresh_token": encrypted_new_refresh_token,
                "token_expires_at": token_expires_at,
                "granted_scopes": granted_scopes,
                "connection_status": "active",
            })
            .eq("account_id", account["account_id"])
            .eq("user_id", current_user["user_id"])
            .execute()
        )

        if not update_result.data:
            raise Exception("Google token update could not be confirmed.")

        return {
            "status": "success",
            "message": "Google tokens refreshed and stored securely.",
            "provider": "Google",
            "account_id": account["account_id"],
            "token_expires_at": token_expires_at,
            "tokens_encrypted": True,
            "tokens_returned": False,
        }

    except HTTPException:
        raise

    except ValueError as error:
        print("GOOGLE REFRESH ERROR:", repr(error))
        raise HTTPException(
            status_code=401,
            detail="Google token refresh failed. Reauthorization may be required."
        )

    except Exception as error:
        print("GOOGLE REFRESH ERROR:", repr(error))
        raise HTTPException(
            status_code=500,
            detail="Google token refresh failed."
        )


# --------------------------------------------------
# Disconnect Google account
# --------------------------------------------------

@router.delete("/oauth/google/disconnect")
async def disconnect_google_account(
    current_user: dict = Depends(get_current_user)
):
    try:
        supabase = get_supabase_client()
        supabase.postgrest.auth(
            current_user["access_token"]
        )

        result = (
            supabase.table("connected_account")
            .update({
                "connection_status": "disconnected",
                "encrypted_access_token": "",
                "encrypted_refresh_token": "",
            })
            .eq("user_id", current_user["user_id"])
            .eq("provider", "Google")
            .eq("connection_status", "active")
            .execute()
        )

        if not result.data:
            raise HTTPException(
                status_code=404,
                detail="No active Google connection was found."
            )

        return {
            "status": "success",
            "message": "Google connection disconnected and local tokens cleared.",
            "provider": "Google",
            "tokens_cleared": True,
        }

    except HTTPException:
        raise

    except Exception as error:
        print("GOOGLE DISCONNECT ERROR:", repr(error))
        raise HTTPException(
            status_code=500,
            detail="Could not disconnect Google account."
        )

@router.get("/oauth/google/discovery-capabilities")
async def google_discovery_capabilities(
    current_user=Depends(get_current_user)
):
    from app.integrations.google import (
        get_google_app_discovery_capabilities
    )

    return get_google_app_discovery_capabilities()

# --------------------------------------------------
# Import third-party applications from provider files
# --------------------------------------------------

@router.post("/applications/import")
async def import_third_party_applications(
    account_id: str = Form(...),
    file: UploadFile = File(...),
    current_user: dict = Depends(get_current_user)
):
    try:
        # Limit uploads to 5 MB.
        content = await file.read(5 * 1024 * 1024 + 1)

        if len(content) > 5 * 1024 * 1024:
            raise HTTPException(
                status_code=413,
                detail="File exceeds the 5 MB upload limit."
            )

        filename = (file.filename or "").lower()

        if not (filename.endswith(".json") or filename.endswith(".csv")):
            raise HTTPException(
                status_code=400,
                detail="Only JSON and CSV files are supported."
            )

        # Parse uploaded data.
        try:
            decoded = content.decode("utf-8-sig")

            if filename.endswith(".json"):
                parsed = json.loads(decoded)
                applications = parsed.get("applications", [])

            else:
                applications = {}

                for row in csv.DictReader(io.StringIO(decoded)):
                    name = (row.get("application_name") or "").strip()
                    permission_name = (
                        row.get("permission_name") or ""
                    ).strip()

                    if not name:
                        continue

                    if name not in applications:
                        applications[name] = {
                            "application_name": name,
                            "permissions": []
                        }

                    if permission_name:
                        applications[name]["permissions"].append({
                            "permission_name": permission_name,
                            "status": (
                                row.get("status") or "unknown"
                            ).strip().lower()
                        })

                applications = list(applications.values())

        except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
            raise HTTPException(
                status_code=400,
                detail="The uploaded file could not be parsed."
            )

        if not isinstance(applications, list) or not applications:
            raise HTTPException(
                status_code=400,
                detail="No applications were found in the uploaded file."
            )

        if len(applications) > 500:
            raise HTTPException(
                status_code=400,
                detail="The file contains too many applications."
            )

        # Use the authenticated user's Supabase session.
        supabase = get_supabase_client()
        supabase.postgrest.auth(current_user["access_token"])

        # Confirm that the account belongs to this user.
        account_result = (
            supabase.table("connected_account")
            .select(
                "account_id, provider_account_id, provider, connection_status"
            )
            .eq("account_id", account_id)
            .eq("user_id", current_user["user_id"])
            .eq("connection_status", "active")
            .execute()
        )

        if not account_result.data:
            raise HTTPException(
                status_code=404,
                detail="Connected account not found or inactive."
            )

        account = account_result.data[0]
        provider = account["provider"]

        imported_count = 0
        permission_count = 0
        uploaded_at = datetime.now(timezone.utc).isoformat()

        for item in applications:
            if not isinstance(item, dict):
                continue

            application_name = str(
                item.get("application_name") or ""
            ).strip()

            if not application_name:
                continue

            permissions = item.get("permissions", [])

            if not isinstance(permissions, list):
                continue

            # Find an existing application for this account.
            existing_app = (
                supabase.table("application")
                .select("application_id")
                .eq("account_id", account_id)
                .eq("application_name", application_name)
                .execute()
            )

            if existing_app.data:
                application_id = existing_app.data[0]["application_id"]
            else:
                new_app = (
                    supabase.table("application")
                    .insert({
                        "account_id": account_id,
                        "provider_account_id": account["provider_account_id"],
                        "application_name": application_name,
                        "provider": provider
                    })
                    .execute()
                )

                if not new_app.data:
                    raise Exception(
                        "Could not create application record."
                    )

                application_id = new_app.data[0]["application_id"]

            imported_permissions = []

            for permission_item in permissions:
                if isinstance(permission_item, str):
                    permission_name = permission_item.strip()
                    permission_status = "unknown"

                elif isinstance(permission_item, dict):
                    permission_name = str(
                        permission_item.get("permission_name") or ""
                    ).strip()

                    permission_status = str(
                        permission_item.get("status") or "unknown"
                    ).strip().lower()

                else:
                    continue

                if not permission_name:
                    continue

                # Find or create the permission.
                existing_permission = (
                    supabase.table("permission")
                    .select("permission_id")
                    .eq("application_id", application_id)
                    .eq("permission_name", permission_name)
                    .execute()
                )

                if existing_permission.data:
                    permission_id = existing_permission.data[0]["permission_id"]
                else:
                    new_permission = (
                        supabase.table("permission")
                        .insert({
                            "application_id": application_id,
                            "permission_name": permission_name
                        })
                        .execute()
                    )

                    if not new_permission.data:
                        raise Exception(
                            "Could not save application permission."
                        )

                    permission_id = new_permission.data[0]["permission_id"]

                # Record the permission status as reported by the source.
                supabase.table("permission_snapshot").insert({
                    "permission_id": permission_id,
                    "recorded_at": uploaded_at,
                    "status": permission_status
                }).execute()

                imported_permissions.append({
                    "permission_name": permission_name,
                    "status": permission_status
                })

                permission_count += 1

            # Save evidence and import history.
            supabase.table("app_snapshot").insert({
                "user_id": current_user["user_id"],
                "application_id": application_id,
                "captured_at": uploaded_at,
                "snapshot_data": {
                    "source": "user_upload",
                    "provider": provider,
                    "filename": file.filename,
                    "uploaded_at": uploaded_at,
                    "permissions": imported_permissions
                }
            }).execute()

            imported_count += 1

        return {
            "status": "success",
            "provider": provider,
            "applications_imported": imported_count,
            "permissions_imported": permission_count,
            "source": "user_upload",
            "message": "Application information imported successfully."
        }

    except HTTPException:
        raise

    except Exception as error:
        print("APPLICATION IMPORT ERROR:", repr(error))
        raise HTTPException(
            status_code=500,
            detail="Application import failed. Check the backend terminal."
        )


# --------------------------------------------------
# Retrieve imported third-party applications
# --------------------------------------------------

@router.get("/applications")
async def get_third_party_applications(
    current_user: dict = Depends(get_current_user)
):
    try:
        # Authenticate database operations using the user's session.
        supabase = get_supabase_client()
        supabase.postgrest.auth(current_user["access_token"])

        user_id = current_user["user_id"]

        # Retrieve all connected accounts belonging to this user.
        accounts_result = (
            supabase.table("connected_account")
            .select("account_id, provider, connection_status")
            .eq("user_id", user_id)
            .execute()
        )

        accounts = accounts_result.data or []

        if not accounts:
            return {
                "status": "success",
                "total": 0,
                "applications": []
            }

        account_map = {
            account["account_id"]: account
            for account in accounts
        }

        account_ids = list(account_map.keys())

        # Retrieve applications belonging to these accounts.
        applications_result = (
            supabase.table("application")
            .select(
                "application_id, account_id, application_name, provider"
            )
            .in_("account_id", account_ids)
            .execute()
        )

        applications = applications_result.data or []

        if not applications:
            return {
                "status": "success",
                "total": 0,
                "applications": []
            }

        application_ids = [
            app["application_id"] for app in applications
        ]

        # Retrieve permissions for all applications.
        permissions_result = (
            supabase.table("permission")
            .select(
                "permission_id, application_id, permission_name"
            )
            .in_("application_id", application_ids)
            .execute()
        )

        permissions = permissions_result.data or []

        permission_ids = [
            permission["permission_id"]
            for permission in permissions
        ]

        # Retrieve permission history, newest first.
        latest_status = {}

        if permission_ids:
            snapshots_result = (
                supabase.table("permission_snapshot")
                .select("permission_id, recorded_at, status")
                .in_("permission_id", permission_ids)
                .order("recorded_at", desc=True)
                .execute()
            )

            for snapshot in snapshots_result.data or []:
                permission_id = snapshot["permission_id"]

                if permission_id not in latest_status:
                    latest_status[permission_id] = snapshot

        # Retrieve application upload history, newest first.
        app_history = {}

        history_result = (
            supabase.table("app_snapshot")
            .select(
                "application_id, captured_at, snapshot_data"
            )
            .in_("application_id", application_ids)
            .eq("user_id", user_id)
            .order("captured_at", desc=True)
            .execute()
        )

        for snapshot in history_result.data or []:
            application_id = snapshot["application_id"]

            if application_id not in app_history:
                app_history[application_id] = snapshot

        # Group permissions under their applications.
        permission_map = {}

        for permission in permissions:
            application_id = permission["application_id"]
            status_record = latest_status.get(
                permission["permission_id"]
            )

            permission_data = {
                "permission_id": permission["permission_id"],
                "permission_name": permission["permission_name"],
                "status": (
                    status_record["status"]
                    if status_record else "unknown"
                ),
                "recorded_at": (
                    status_record["recorded_at"]
                    if status_record else None
                )
            }

            permission_map.setdefault(
                application_id, []
            ).append(permission_data)

        # Build the final application list.
        result = []

        for app in applications:
            application_id = app["application_id"]
            account = account_map.get(app["account_id"], {})
            history = app_history.get(application_id)

            result.append({
                "application_id": application_id,
                "application_name": app["application_name"],
                "provider": app.get("provider") or account.get("provider"),
                "account_id": app["account_id"],
                "connection_status": account.get("connection_status"),
                "permissions": permission_map.get(
                    application_id, []
                ),
                "latest_import": (
                    history["snapshot_data"]
                    if history else None
                ),
                "last_updated": (
                    history["captured_at"]
                    if history else None
                )
            })

        return {
            "status": "success",
            "total": len(result),
            "applications": result
        }

    except Exception as error:
        print("APPLICATION LIST ERROR:", repr(error))
        raise HTTPException(
            status_code=500,
            detail="Could not retrieve applications. Check the backend terminal."
        )
