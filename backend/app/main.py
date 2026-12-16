from fastapi import FastAPI

from app.api.routes import router
from app.api.auth import router as auth_router
from app.core.config import settings


app = FastAPI(
    title=settings.APP_NAME,
    description="AI-powered personal data privacy auditing system",
    version=settings.APP_VERSION
)

# Existing API routes
app.include_router(router)

# Authentication routes
app.include_router(auth_router)
