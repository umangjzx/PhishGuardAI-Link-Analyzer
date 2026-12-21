import os
import sys
from pathlib import Path

for key in ("LLM_PROVIDER", "LLM_BASE_URL", "LLM_MODEL", "LLM_API_KEY", "GOOGLE_SAFE_BROWSING_API_KEY",
            "VIRUSTOTAL_API_KEY", "URLHAUS_API_KEY"):
    os.environ.pop(key, None)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
