from pydantic import BaseModel


class QueryRequest(BaseModel):
    text: str


class PlaybookRequest(BaseModel):
    name: str
    content: str
