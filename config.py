"""Load settings from a .env file in the project folder (S-08).

With Docker Compose the variables are already set and win; without Docker this makes
the same .env work for a plain `streamlit run app.py`. Real values never go into git:
.env is listed in .gitignore, .env.example shows the names.
"""
import os

_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")


def load_env(path: str = _PATH) -> None:
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            value = value.strip().strip('"').strip("'")
            if value:  # an empty value in .env keeps the default
                os.environ.setdefault(key.strip(), value)


load_env()
