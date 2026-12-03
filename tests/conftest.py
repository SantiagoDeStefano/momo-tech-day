import os
import sys
from pathlib import Path

# Tests must not pick up a developer's .env (real keys, a live provider): point the
# loader at a path that does not exist before api.settings is imported.
os.environ["PC_ENV_FILE"] = str(Path(__file__).parent / "no.env")
os.environ.setdefault("LLM_PROVIDER", "off")
os.environ.setdefault("RDAP_ENABLED", "0")
os.environ["SANDBOX_URL"] = ""  # tests never reach the sandbox service; sandbox tests start it in-process
os.environ.setdefault("PC_DATA_DIR", str(Path(__file__).parent / ".tmpdata"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
