"""Where the shipped files (dashboard, agents, hooks) and the daemon's own data live."""
import os
from pathlib import Path


def asset_root() -> Path:
    """The checkout when running from one, otherwise the copy inside the installed package."""
    base = Path(__file__).resolve().parent.parent
    return base if (base / "dashboard").is_dir() else base / "cyber_agents_assets"


def state_dir() -> Path:
    """The daemon's settings, database and threat files. Private to the user."""
    path = Path(os.environ.get("CYBER_HARNESS_STATE_DIR") or Path.home() / ".aegissiem-daemon").expanduser()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path
