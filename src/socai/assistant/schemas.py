from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class ConversationSource(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^S[1-9][0-9]*$", max_length=12)
    kind: str = Field(default="", max_length=48)
    case_id: str | None = Field(default=None, max_length=64)
    run_id: str | None = Field(default=None, max_length=64)
    evidence_id: str | None = Field(default=None, max_length=128)
    snapshot_id: str | None = Field(default=None, max_length=128)


class ChatTurn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=3000)
    source_refs: list[ConversationSource] = Field(default_factory=list, max_length=8)
    # How the application produced an earlier assistant turn (direct query, stored lookup, model...), echoed back by the client.
    answer_origin: str | None = Field(default=None, max_length=48, pattern=r"^[a-z_]+$")


def canonical_time(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("Time must be an ISO 8601 timestamp with timezone") from None
    if moment.tzinfo is None:
        raise ValueError("Time must include a timezone, for example +07:00 or Z")
    return moment.astimezone(timezone.utc).isoformat()


class ChatFilters(BaseModel):
    model_config = ConfigDict(extra="forbid")
    host: str | None = Field(default=None, min_length=1, max_length=253)
    case_id: str | None = None
    run_id: str | None = None
    since: str | None = Field(default=None, max_length=64)
    until: str | None = Field(default=None, max_length=64)

    @field_validator("case_id", "run_id")
    @classmethod
    def identifier(cls, value):
        if value is None:
            return value
        try:
            return str(uuid.UUID(value))
        except (ValueError, TypeError):
            raise ValueError("Expected a full case/run UUID") from None

    @field_validator("host")
    @classmethod
    def host_name(cls, value):
        if value is not None and (value != value.strip() or any(ord(c) < 32 for c in value)):
            raise ValueError("Host must be a hostname without surrounding whitespace")
        return value.casefold() if value is not None else None

    @field_validator("since", "until")
    @classmethod
    def timestamp(cls, value):
        return canonical_time(value)

    @model_validator(mode="after")
    def time_range(self):
        if self.since and self.until and datetime.fromisoformat(self.since) > datetime.fromisoformat(self.until):
            raise ValueError("since must not be later than until")
        return self


class AssistantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message: str = Field(min_length=1, max_length=2000)
    history: list[ChatTurn] = Field(default_factory=list, max_length=8)
    mode: Literal["auto", "history", "general"] = "auto"
    response_language: Literal["vi", "en"] = "vi"
    filters: ChatFilters = Field(default_factory=ChatFilters)

    @field_validator("message")
    @classmethod
    def meaningful(cls, value):
        if not value.strip():
            raise ValueError("Message cannot be blank")
        return value.strip()
