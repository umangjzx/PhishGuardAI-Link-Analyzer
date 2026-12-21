"""PhishGuard API (FastAPI). Run: `uvicorn app:app` or `python app.py`."""

from __future__ import annotations

import os

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # python-dotenv is optional
    pass

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from phishguard import __version__
from phishguard.agent import Investigator

app = FastAPI(title="PhishGuard", version=__version__,
              description="Evidence-based link analysis for the PhishGuard browser extension.")

# The browser extension and local tools only; not the open web.
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5000", "http://127.0.0.1:5000"],
                   allow_origin_regex=r"^(chrome|moz)-extension://.*$", allow_methods=["GET", "POST"],
                   allow_headers=["Content-Type"])

investigator = Investigator()


class AnalyzeRequest(BaseModel):
    url: str


@app.post("/analyze")
def analyze(body: AnalyzeRequest):
    """Returns `safe` (false only for 'dangerous') plus verdict, risk score and the evidence behind it."""
    try:
        return investigator.investigate(body.url).to_dict()
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)


@app.get("/health")
def health():
    cfg = investigator.llm_config
    return {"status": "ok", "version": __version__, "mode": f"llm:{cfg.model}" if cfg else "rules"}


if __name__ == "__main__":
    uvicorn.run(app, host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5000")))
