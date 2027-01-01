"""Where the shipped files (dashboard, agents, hooks) live."""
from pathlib import Path


def asset_root() -> Path:
    """The checkout when running from one, otherwise the copy inside the installed package."""
    base = Path(__file__).resolve().parent.parent
    return base if (base / "dashboard").is_dir() else base / "cyber_agents_assets"
