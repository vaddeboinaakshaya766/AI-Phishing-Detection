from datetime import datetime
from pydantic import BaseModel, Field

class EmailRequest(BaseModel):
    subject: str = Field(default="", max_length=500)
    sender: str = Field(default="", max_length=500)
    body: str = Field(min_length=1, max_length=100_000)

class UrlRequest(BaseModel):
    url: str = Field(min_length=4, max_length=4096)

class ScanResult(BaseModel):
    id: int
    kind: str
    verdict: str
    risk_score: int
    summary: str
    indicators: list[str]
    created_at: datetime

class ScanList(BaseModel):
    items: list[ScanResult]
    total: int
