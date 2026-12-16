#reusable Supabase client for your backend
from supabase import Client, create_client

from app.core.config import settings


def get_supabase_client() -> Client:
    return create_client(
        settings.SUPABASE_URL,
        settings.SUPABASE_KEY
    )