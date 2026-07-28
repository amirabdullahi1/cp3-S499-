#!/usr/bin/env python3
"""Export the FastAPI-generated OpenAPI document to docs/api/openapi.json.

The backend's Swagger (/docs and /openapi.json) is generated from the route
code at runtime, so the *deployed* docs can never drift from the deployed
backend. What can drift is any copy checked into the repo. This script
refreshes the committed copy from the code; ``--check`` exits non-zero when
the two differ, so CI fails any push that changes a route without
re-exporting.

Usage:
    python scripts/export_openapi.py          # rewrite docs/api/openapi.json
    python scripts/export_openapi.py --check  # verify the committed copy
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "docs" / "api" / "openapi.json"


def operations(spec_text: str) -> set[str]:
    spec = json.loads(spec_text)
    return {
        f"{method.upper()} {path}"
        for path, ops in spec.get("paths", {}).items()
        for method in ops
        if method in {"get", "head", "post", "put", "patch", "delete"}
    }


def main() -> int:
    sys.path.insert(0, str(ROOT))
    from backend.api.main import app  # deferred: needs backend deps installed

    generated = json.dumps(app.openapi(), indent=2) + "\n"
    committed = TARGET.read_text() if TARGET.exists() else None

    if "--check" in sys.argv[1:]:
        if committed == generated:
            print(f"OK: {TARGET.relative_to(ROOT)} matches the backend code.")
            return 0
        print(f"DRIFT: {TARGET.relative_to(ROOT)} does not match the backend code.")
        if committed is not None:
            new_spec, old_spec = json.loads(generated), json.loads(committed)
            new_ops, old_ops = operations(generated), operations(committed)
            for op in sorted(new_ops - old_ops):
                print(f"  + {op} (in code, not in committed spec)")
            for op in sorted(old_ops - new_ops):
                print(f"  - {op} (in committed spec, not in code)")
            for op in sorted(new_ops & old_ops):
                method, path = op.split(" ", 1)
                if new_spec["paths"][path][method.lower()] != old_spec["paths"][path][method.lower()]:
                    print(f"  ~ {op} (operation definition changed)")
            new_schemas = new_spec.get("components", {}).get("schemas", {})
            old_schemas = old_spec.get("components", {}).get("schemas", {})
            for name in sorted(new_schemas.keys() - old_schemas.keys()):
                print(f"  + schema {name}")
            for name in sorted(old_schemas.keys() - new_schemas.keys()):
                print(f"  - schema {name}")
            for name in sorted(new_schemas.keys() & old_schemas.keys()):
                if new_schemas[name] != old_schemas[name]:
                    print(f"  ~ schema {name} (changed)")
        print("Fix: python scripts/export_openapi.py  (then commit the result)")
        return 1

    TARGET.parent.mkdir(parents=True, exist_ok=True)
    TARGET.write_text(generated)
    print(f"Wrote {TARGET.relative_to(ROOT)} ({len(operations(generated))} operations).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
