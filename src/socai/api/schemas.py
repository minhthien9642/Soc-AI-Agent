from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid")
    api_key: str = Field(default="", max_length=512, repr=False)
    username: str = Field(default="", max_length=120)
    password: str = Field(default="", max_length=256, repr=False)


class Review(BaseModel):
    model_config = ConfigDict(extra="forbid")
    analyst: str = Field(default="", max_length=120)
    verdict: str = Field(pattern="^(malicious|benign|inconclusive)$")
    note: str = Field(default="", max_length=8000)


class CaseInvestigationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=8, max_length=2000)
    urgent: bool = False
