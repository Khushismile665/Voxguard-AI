"""Run VoxGuard AI end-to-end verification from `src.main`."""

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.run_e2e import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
