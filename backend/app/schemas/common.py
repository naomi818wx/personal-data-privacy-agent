#These schemas ensure that your API returns consistent, validated JSON responses.
from pydantic import BaseModel


class HomeResponse(BaseModel):
    message: str
    status: str
    version: str


class SystemStatusResponse(BaseModel):
    status: str
    message: str