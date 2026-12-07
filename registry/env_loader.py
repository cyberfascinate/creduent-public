# Copyright 2026 IDevSec
# Licensed under the Apache License, Version 2.0

import os
import sys


def load_local_env():
    """Loads .env.local or .env from the registry root if present."""
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    for filename in [".env.local", ".env"]:
        filepath = os.path.join(base_dir, filename)
        if os.path.exists(filepath):
            try:
                with open(filepath, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#") or "=" not in line:
                            continue
                        key, val = line.split("=", 1)
                        key = key.strip()
                        val = val.strip()
                        if (val.startswith('"') and val.endswith('"')) or (
                            val.startswith("'") and val.endswith("'")
                        ):
                            val = val[1:-1]
                        if not os.environ.get(key):
                            os.environ[key] = val
            except Exception as e:
                print(
                    f"[-] Warning: Failed to load environment file {filename}: {e}",
                    file=sys.stderr,
                )

