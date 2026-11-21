import os
import sys
from pathlib import Path

os.environ.setdefault("LLM_PROVIDER", "off")
os.environ.setdefault("RDAP_ENABLED", "0")
os.environ.setdefault("PC_DATA_DIR", str(Path(__file__).parent / ".tmpdata"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
