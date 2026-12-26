"""Extract FastAPI routes of ServerGuard Central from the source (read-only).

Usage: python3 -I docs/tools/extract_routes.py installer/fastapi > routes.json
"""
import ast
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(sys.argv[1])
models: dict[str, list[tuple[str, str, str]]] = {}
routes = []
consts: dict[str, str] = {}

for path in sorted(ROOT.glob("*.py")):
    src = path.read_text(encoding="utf-8")
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                consts[node.targets[0].id] = node.value.value
        if isinstance(node, ast.ClassDef) and any(
            (isinstance(b, ast.Name) and b.id == "BaseModel") or (isinstance(b, ast.Attribute) and b.attr == "BaseModel")
            for b in node.bases
        ):
            fields = []
            for item in node.body:
                if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                    default = ast.unparse(item.value) if item.value is not None else ""
                    fields.append((item.target.id, ast.unparse(item.annotation), default))
            models[node.name] = fields

for path in sorted(ROOT.glob("*.py")):
    src = path.read_text(encoding="utf-8")
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)):
                continue
            method = dec.func.attr
            if method not in ("get", "post", "put", "patch", "delete") or not dec.args:
                continue
            arg = dec.args[0]
            if isinstance(arg, ast.Constant):
                route = arg.value
            elif isinstance(arg, ast.BinOp) and isinstance(arg.left, ast.Name) and isinstance(arg.right, ast.Constant):
                route = consts.get(arg.left.id, arg.left.id) + arg.right.value
            else:
                route = ast.unparse(arg)
            body = ast.unparse(node)
            auth = []
            for m in re.finditer(r'authorize\(authorization, [\'"]([a-z]+)[\'"]', body):
                auth.append(f"role:{m.group(1)}")
            if "require_super_admin" in body or "access.is_super" in body and "Super" in body:
                auth.append("super_admin")
            if "agent_from_token" in body:
                auth.append("agent_token")
            if re.search(r"verify_token\(", body) and not auth:
                auth.append("session")
            DEFAULTS = {"mail_api.py": "super_admin", "protected_operations_api.py": "session",
                        "security_keys_api.py": "session", "notifications.py": "session",
                        "admin_management_api.py": "super_admin", "viewer_api.py": "role:viewer",
                        "sessions.py": "session"}
            if "require_super_admin" in body:
                auth.append("super_admin")
            if not auth and path.name in DEFAULTS and "authorization" in [a.arg for a in node.args.args]:
                auth.append(DEFAULTS[path.name])
            if "authorization" not in [a.arg for a in node.args.args] and not auth:
                auth.append("none")
            params = []
            body_model = None
            for a in node.args.args:
                ann = ast.unparse(a.annotation) if a.annotation else ""
                if a.arg in ("authorization", "request", "idempotency_key"):
                    continue
                if ann in models:
                    body_model = ann
                else:
                    params.append(f"{a.arg}: {ann}")
            doc = ast.get_docstring(node) or ""
            routes.append(
                {
                    "file": path.name,
                    "line": node.lineno,
                    "method": method.upper(),
                    "path": route,
                    "handler": node.name,
                    "auth": sorted(set(auth)) or ["see code"],
                    "params": params,
                    "body": body_model,
                    "doc": doc.split("\n")[0],
                }
            )

json.dump({"routes": routes, "models": models}, sys.stdout, ensure_ascii=False, indent=1)
