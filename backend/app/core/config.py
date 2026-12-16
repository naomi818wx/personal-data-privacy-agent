# Create application configuration
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    APP_NAME: str = "Personal Data Privacy Agent"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = True

    # Supabase configuration
    SUPABASE_URL: str
    SUPABASE_KEY: str

    # Microsoft OAuth configuration
    MICROSOFT_CLIENT_ID: str
    MICROSOFT_CLIENT_SECRET: str
    MICROSOFT_TENANT_ID: str
    MICROSOFT_REDIRECT_URI: str

    GOOGLE_CLIENT_ID: str
    GOOGLE_CLIENT_SECRET: str
    GOOGLE_REDIRECT_URI: str

    META_APP_ID: str
    META_APP_SECRET: str
    META_REDIRECT_URI: str = ""

    # Token encryption
    TOKEN_ENCRYPTION_KEY: str
    

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )


settings = Settings()
