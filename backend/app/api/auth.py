from fastapi import APIRouter, HTTPException, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel
from supabase import Client

from app.core.database import get_supabase_client


router = APIRouter(prefix="/auth", tags=["Authentication"])

security = HTTPBearer()


# --------------------------------------------------
# Request models
# --------------------------------------------------

class RegisterRequest(BaseModel):
    email: str
    password: str


class LoginRequest(BaseModel):
    email: str
    password: str


# --------------------------------------------------
# Create local user profile if it does not exist
# --------------------------------------------------

def ensure_user_profile(supabase: Client, user_id: str, email: str):
    result = (
        supabase.table("users")
        .select("user_id")
        .eq("user_id", user_id)
        .execute()
    )

    if not result.data:
        supabase.table("users").insert({
            "user_id": user_id,
            "email": email
        }).execute()


# --------------------------------------------------
# User registration
# --------------------------------------------------

@router.post("/register")
def register(request: RegisterRequest):

    try:
        supabase = get_supabase_client()

        response = supabase.auth.sign_up({
            "email": request.email,
            "password": request.password
        })

        if not response.user:
            raise HTTPException(
                status_code=400,
                detail="Registration was unsuccessful."
            )

        user = response.user
        session = response.session

        # Create profile immediately if Supabase
        # returns a session (email confirmation disabled).
        if session:
            supabase.postgrest.auth(session.access_token)

            ensure_user_profile(
                supabase,
                str(user.id),
                user.email or request.email
            )

        return {
            "status": "success",
            "message": (
                "Registration successful. You can now log in."
                if session
                else "Registration received. Please confirm your email before logging in."
            ),
            "user_id": str(user.id),
            "email": user.email,
            "email_confirmation_required": session is None
        }

    except HTTPException:
        raise

    except Exception as error:
        print("REGISTRATION ERROR:", repr(error))

        raise HTTPException(
            status_code=400,
            detail="Registration failed. Check your email and password."
        )


# --------------------------------------------------
# User login
# --------------------------------------------------

@router.post("/login")
def login(request: LoginRequest):

    try:
        supabase = get_supabase_client()

        response = supabase.auth.sign_in_with_password({
            "email": request.email,
            "password": request.password
        })

        if not response.session or not response.user:
            raise HTTPException(
                status_code=401,
                detail="Invalid login credentials."
            )

        session = response.session
        user = response.user

        # Apply authenticated user's JWT for RLS.
        supabase.postgrest.auth(session.access_token)

        ensure_user_profile(
            supabase,
            str(user.id),
            user.email or request.email
        )

        return {
            "status": "success",
            "message": "Login successful.",
            "user": {
                "user_id": str(user.id),
                "email": user.email
            },
            "session": {
                "access_token": session.access_token,
                "refresh_token": session.refresh_token,
                "token_type": session.token_type,
                "expires_in": session.expires_in
            }
        }

    except HTTPException:
        raise

    except Exception as error:
        print("LOGIN ERROR:", repr(error))

        raise HTTPException(
            status_code=401,
            detail="Login failed. Check your credentials."
        )


# --------------------------------------------------
# Verify authenticated user
# --------------------------------------------------

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    try:
        supabase = get_supabase_client()

        token = credentials.credentials

        response = supabase.auth.get_user(token)

        if not response.user:
            raise HTTPException(
                status_code=401,
                detail="Invalid authentication token."
            )

        user = response.user

        # Apply the verified JWT to database requests.
        supabase.postgrest.auth(token)

        return {
            "user_id": str(user.id),
            "email": user.email,
            "access_token": token
        }

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            status_code=401,
            detail="Authentication required or token expired."
        )


# --------------------------------------------------
# Get currently authenticated user
# --------------------------------------------------

@router.get("/me")
def get_me(
    current_user: dict = Depends(get_current_user)
):
    return {
        "status": "success",
        "user": {
            "user_id": current_user["user_id"],
            "email": current_user["email"]
        }
    }
