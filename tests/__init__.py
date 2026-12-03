"""Configure sys.path so unittest discovery finds shared, pipeline, and frontend modules."""

from pathlib import Path
import sys

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
for _p in (_ROOT / "pipeline", _ROOT / "frontend"):
    if str(_p) not in sys.path:
        sys.path.append(str(_p))
