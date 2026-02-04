#!/usr/bin/env python3
"""routeaudit — Python Web Framework Route Security Auditor.

Zero-dependency static analysis that scans Flask, FastAPI, and Django
route definitions for security antipatterns: missing auth, CORS
misconfiguration, debug mode, exposed admin endpoints, SQL injection,
hardcoded secrets, and more.

Usage:
    python routeaudit.py [path]             # Scan project
    python routeaudit.py --verbose          # Show details
    python routeaudit.py --json             # JSON output
    python routeaudit.py --check 80         # CI gate

Copyright 2026 Kris Kimmerle. MIT License.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


VERSION = "0.1.0"


# ── Constants ────────────────────────────────────────────────────────────────

# Sensitive route patterns that should have authentication
SENSITIVE_PATTERNS = [
    r'/admin', r'/api/admin', r'/dashboard',
    r'/users?/', r'/api/users?', r'/account',
    r'/settings', r'/config', r'/profile',
    r'/payment', r'/billing', r'/checkout', r'/order',
    r'/delete', r'/remove', r'/destroy',
    r'/internal', r'/private', r'/management',
    r'/export', r'/download', r'/backup',
    r'/upload', r'/import',
    r'/token', r'/auth/reset', r'/password',
    r'/api/v\d+/(users|admin|config|settings)',
]

# Auth decorator patterns
AUTH_DECORATORS = {
    # Flask
    "login_required", "roles_required", "roles_accepted",
    "auth_required", "permission_required", "jwt_required",
    "token_required", "authenticate", "requires_auth",
    "flask_login.login_required",
    # FastAPI
    "Depends",  # When used with auth dependency
    # Django
    "login_required", "permission_required", "user_passes_test",
    "staff_member_required",
    # Generic
    "authenticated", "require_auth", "protected",
    "authorize", "requires_permission",
}

# Rate limiting decorator patterns
RATE_LIMIT_DECORATORS = {
    "limiter.limit", "ratelimit", "rate_limit", "throttle",
    "slowapi.limiter.limit", "flask_limiter",
}

# Framework route decorator patterns
FLASK_ROUTE_DECORATORS = {
    "route", "get", "post", "put", "delete", "patch",
    "app.route", "app.get", "app.post", "app.put",
    "app.delete", "app.patch",
    "bp.route", "bp.get", "bp.post", "bp.put",
    "blueprint.route",
}

FASTAPI_ROUTE_DECORATORS = {
    "get", "post", "put", "delete", "patch", "options", "head",
    "app.get", "app.post", "app.put", "app.delete", "app.patch",
    "router.get", "router.post", "router.put", "router.delete",
    "router.patch", "api_router.get", "api_router.post",
}

DJANGO_URL_PATTERNS = {"path", "re_path", "url"}

# Secret patterns
SECRET_PATTERNS = [
    (r'(?i)secret[_-]?key\s*=\s*["\'][a-zA-Z0-9_-]{16,}["\']', "hardcoded secret key"),
    (r'(?i)api[_-]?key\s*=\s*["\'][a-zA-Z0-9_-]{16,}["\']', "hardcoded API key"),
    (r'(?i)password\s*=\s*["\'][^"\']{8,}["\']', "hardcoded password"),
    (r'(?i)database.*=\s*["\'].*://\w+:\w+@', "database URL with credentials"),
]


# ── Data structures ──────────────────────────────────────────────────────────

@dataclass
class Route:
    """A detected web route."""
    path: str
    method: str
    handler: str
    line: int
    framework: str
    decorators: list[str] = field(default_factory=list)
    has_auth: bool = False
    has_rate_limit: bool = False


@dataclass
class Finding:
    """A security finding."""
    rule: str
    severity: str
    message: str
    file: str
    line: int
    detail: str = ""
    fix: str = ""


@dataclass
class FileResult:
    """Results for a single file."""
    path: str
    routes: list[Route] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    framework: str = ""


@dataclass
class Report:
    """Full scan report."""
    path: str
    files_scanned: int = 0
    files_with_routes: int = 0
    total_routes: int = 0
    results: list[FileResult] = field(default_factory=list)

    @property
    def total_findings(self) -> int:
        return sum(len(r.findings) for r in self.results)

    @property
    def critical_count(self) -> int:
        return sum(1 for r in self.results for f in r.findings if f.severity == "critical")

    @property
    def warning_count(self) -> int:
        return sum(1 for r in self.results for f in r.findings if f.severity == "warning")

    @property
    def score(self) -> float:
        if self.total_routes == 0:
            return 100.0
        penalty = sum(
            10 if f.severity == "critical" else 3 if f.severity == "warning" else 1
            for r in self.results for f in r.findings
        )
        return round(max(0.0, 100.0 - penalty), 1)

    @property
    def grade(self) -> str:
        s = self.score
        if s >= 95: return "A+"
        elif s >= 90: return "A"
        elif s >= 80: return "B"
        elif s >= 70: return "C"
        elif s >= 60: return "D"
        else: return "F"


# ── AST helpers ──────────────────────────────────────────────────────────────

def _get_call_name(node: ast.Call) -> str | None:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    elif isinstance(func, ast.Attribute):
        parts = []
        current = func
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if isinstance(current, ast.Name):
            parts.append(current.id)
            return ".".join(reversed(parts))
    return None


def _get_decorator_name(dec: ast.AST) -> str | None:
    if isinstance(dec, ast.Name):
        return dec.id
    elif isinstance(dec, ast.Attribute):
        parts = [dec.attr]
        current = dec.value
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if isinstance(current, ast.Name):
            parts.append(current.id)
            return ".".join(reversed(parts))
    elif isinstance(dec, ast.Call):
        return _get_call_name(dec)
    return None


def _get_string_arg(node: ast.Call, pos: int = 0, keyword: str | None = None) -> str | None:
    """Extract a string argument from a function call."""
    if keyword:
        for kw in node.keywords:
            if kw.arg == keyword and isinstance(kw.value, ast.Constant):
                return str(kw.value.value)
    if pos < len(node.args):
        arg = node.args[pos]
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            return arg.value
    return None


# ── Route extraction ─────────────────────────────────────────────────────────

def extract_routes(tree: ast.Module, source: str) -> tuple[list[Route], str]:
    """Extract route definitions from AST. Returns (routes, framework)."""
    routes: list[Route] = []
    framework = detect_framework(source)

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                route = _parse_route_decorator(dec, node, framework)
                if route:
                    # Check all decorators for auth/rate-limit
                    all_decs = [_get_decorator_name(d) or "" for d in node.decorator_list]
                    route.decorators = all_decs
                    route.has_auth = any(
                        any(auth in d for auth in AUTH_DECORATORS)
                        for d in all_decs
                    )
                    route.has_rate_limit = any(
                        any(rl in d for rl in RATE_LIMIT_DECORATORS)
                        for d in all_decs
                    )
                    # FastAPI: check function params for Depends() with auth
                    if framework == "fastapi":
                        route.has_auth = route.has_auth or _has_fastapi_auth_dep(node)
                    routes.append(route)

    return routes, framework


def detect_framework(source: str) -> str:
    """Detect which web framework is used."""
    if "from fastapi" in source or "import fastapi" in source:
        return "fastapi"
    elif "from flask" in source or "import flask" in source:
        return "flask"
    elif "from django" in source or "import django" in source:
        return "django"
    elif "from starlette" in source:
        return "fastapi"  # Starlette-based
    elif "@app.route" in source or "@bp.route" in source:
        return "flask"
    elif "@app.get" in source or "@router.get" in source:
        return "fastapi"
    return ""


def _parse_route_decorator(dec: ast.AST, func: ast.FunctionDef | ast.AsyncFunctionDef,
                            framework: str) -> Route | None:
    """Parse a decorator to extract route information."""
    if not isinstance(dec, ast.Call):
        name = _get_decorator_name(dec)
        if name and name in FLASK_ROUTE_DECORATORS | FASTAPI_ROUTE_DECORATORS:
            return Route(
                path="unknown", method="GET", handler=func.name,
                line=func.lineno, framework=framework,
            )
        return None

    name = _get_call_name(dec)
    if name is None:
        return None

    # Flask: @app.route("/path", methods=["GET", "POST"])
    if any(name.endswith(f".{r}") or name == r for r in FLASK_ROUTE_DECORATORS):
        path = _get_string_arg(dec, 0) or "unknown"
        # Detect method from decorator name or methods kwarg
        method = "GET"
        if name.endswith(".post"):
            method = "POST"
        elif name.endswith(".put"):
            method = "PUT"
        elif name.endswith(".delete"):
            method = "DELETE"
        elif name.endswith(".patch"):
            method = "PATCH"
        else:
            # Check methods keyword
            for kw in dec.keywords:
                if kw.arg == "methods" and isinstance(kw.value, ast.List):
                    methods = []
                    for elt in kw.value.elts:
                        if isinstance(elt, ast.Constant):
                            methods.append(str(elt.value))
                    method = ",".join(methods) if methods else "GET"

        return Route(path=path, method=method, handler=func.name,
                     line=func.lineno, framework=framework or "flask")

    # FastAPI: @app.get("/path"), @router.post("/path")
    if any(name.endswith(f".{r}") or name == r for r in FASTAPI_ROUTE_DECORATORS):
        path = _get_string_arg(dec, 0) or "unknown"
        method = "GET"
        for m in ("get", "post", "put", "delete", "patch", "options", "head"):
            if name.endswith(f".{m}") or name == m:
                method = m.upper()
                break
        return Route(path=path, method=method, handler=func.name,
                     line=func.lineno, framework=framework or "fastapi")

    return None


def _has_fastapi_auth_dep(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Check if a FastAPI function has an auth dependency via Depends()."""
    for arg in func.args.args + func.args.kwonlyargs:
        if arg.annotation:
            # Check for Depends(get_current_user) or similar
            if isinstance(arg.annotation, ast.Call):
                name = _get_call_name(arg.annotation)
                if name == "Depends":
                    # Check if the dependency looks auth-related
                    if arg.annotation.args:
                        dep_arg = arg.annotation.args[0]
                        if isinstance(dep_arg, ast.Name):
                            dep_name = dep_arg.id.lower()
                            if any(kw in dep_name for kw in
                                   ("auth", "user", "token", "session",
                                    "permission", "login", "credential")):
                                return True
        # Also check default values
        # FastAPI uses: current_user: User = Depends(get_current_user)
    # Check defaults
    all_defaults = list(func.args.defaults) + list(func.args.kw_defaults)
    for default in all_defaults:
        if default is None:
            continue
        if isinstance(default, ast.Call):
            name = _get_call_name(default)
            if name == "Depends":
                if default.args:
                    dep_arg = default.args[0]
                    if isinstance(dep_arg, ast.Name):
                        dep_name = dep_arg.id.lower()
                        if any(kw in dep_name for kw in
                               ("auth", "user", "token", "session",
                                "permission", "login", "credential")):
                            return True
    return False


# ── Security checks ──────────────────────────────────────────────────────────

class RouteAuditor:
    """Audits routes and source code for security issues."""

    def __init__(self, filepath: str, source: str, routes: list[Route], framework: str):
        self.filepath = filepath
        self.source = source
        self.routes = routes
        self.framework = framework
        self.findings: list[Finding] = []

    def audit(self) -> list[Finding]:
        try:
            tree = ast.parse(self.source, filename=self.filepath)
        except SyntaxError:
            return []

        self._check_missing_auth()
        self._check_debug_mode(tree)
        self._check_cors(tree)
        self._check_csrf(tree)
        self._check_sql_in_routes(tree)
        self._check_secrets_in_source()
        self._check_file_upload(tree)
        self._check_error_exposure(tree)
        self._check_dangerous_methods()
        self._check_missing_rate_limit()
        self._check_wildcard_routes()
        self._check_security_headers(tree)

        return self.findings

    def _add(self, rule: str, severity: str, message: str, line: int,
             detail: str = "", fix: str = "") -> None:
        self.findings.append(Finding(
            rule=rule, severity=severity, message=message,
            file=self.filepath, line=line, detail=detail, fix=fix,
        ))

    def _check_missing_auth(self) -> None:
        """R01: Sensitive routes without authentication."""
        for route in self.routes:
            if route.has_auth:
                continue

            is_sensitive = False
            matched_pattern = ""
            for pattern in SENSITIVE_PATTERNS:
                if re.search(pattern, route.path, re.IGNORECASE):
                    is_sensitive = True
                    matched_pattern = pattern
                    break

            if is_sensitive:
                self._add(
                    "R01", "critical",
                    f"Sensitive route without auth: {route.method} {route.path}",
                    route.line,
                    f"Route matches sensitive pattern '{matched_pattern}' "
                    f"but has no authentication decorator.",
                    "Add @login_required, Depends(get_current_user), or "
                    "equivalent auth decorator.",
                )

    def _check_debug_mode(self, tree: ast.Module) -> None:
        """R02: Debug mode enabled."""
        for node in ast.walk(tree):
            # app.run(debug=True)
            if isinstance(node, ast.Call):
                name = _get_call_name(node)
                if name and name.endswith(".run"):
                    for kw in node.keywords:
                        if kw.arg == "debug":
                            if isinstance(kw.value, ast.Constant) and kw.value.value is True:
                                self._add(
                                    "R02", "critical",
                                    "Debug mode enabled in app.run()",
                                    node.lineno,
                                    "Debug mode exposes stack traces, enables "
                                    "the debugger, and may allow code execution.",
                                    "Set debug=False or use environment variable: "
                                    "debug=os.environ.get('DEBUG', 'false') == 'true'",
                                )

            # DEBUG = True
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "DEBUG":
                        if isinstance(node.value, ast.Constant) and node.value.value is True:
                            self._add(
                                "R02", "warning",
                                "DEBUG = True detected",
                                node.lineno,
                                "Debug mode should be configurable via environment.",
                                "Use: DEBUG = os.environ.get('DEBUG', 'false').lower() == 'true'",
                            )

    def _check_cors(self, tree: ast.Module) -> None:
        """R03: CORS misconfiguration."""
        # Check for wildcard CORS
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = _get_call_name(node)
                if name and "CORS" in name:
                    # Check for origins="*" or allow_origins=["*"]
                    for kw in node.keywords:
                        if kw.arg in ("origins", "allow_origins", "resources"):
                            if isinstance(kw.value, ast.Constant) and kw.value.value == "*":
                                self._add(
                                    "R03", "critical",
                                    "CORS allows all origins (*)",
                                    node.lineno,
                                    "Wildcard CORS allows any website to make "
                                    "authenticated requests to your API.",
                                    "Specify allowed origins explicitly.",
                                )
                            elif isinstance(kw.value, ast.List):
                                for elt in kw.value.elts:
                                    if isinstance(elt, ast.Constant) and elt.value == "*":
                                        self._add(
                                            "R03", "critical",
                                            "CORS allows all origins (*) in list",
                                            node.lineno,
                                            "Wildcard in CORS origins list.",
                                            "Replace '*' with specific domains.",
                                        )

            # Check for allow_credentials with wildcard
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        name = target.id.upper()
                        if "CORS" in name and "ORIGIN" in name:
                            if isinstance(node.value, ast.Constant) and node.value.value == "*":
                                self._add(
                                    "R03", "critical",
                                    f"CORS wildcard in {target.id}",
                                    node.lineno,
                                    "Wildcard CORS origin.",
                                    "Specify explicit origins.",
                                )

    def _check_csrf(self, tree: ast.Module) -> None:
        """R04: Missing CSRF protection."""
        if self.framework != "flask":
            return

        has_csrf = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = _get_call_name(node)
                if name and ("CSRFProtect" in name or "csrf" in name.lower()):
                    has_csrf = True
                    break
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                if isinstance(node, ast.ImportFrom) and node.module:
                    if "csrf" in node.module.lower():
                        has_csrf = True
                        break

        # Only flag if there are POST/PUT/DELETE routes
        has_mutating = any(
            any(m in r.method for m in ("POST", "PUT", "DELETE", "PATCH"))
            for r in self.routes
        )

        if has_mutating and not has_csrf:
            self._add(
                "R04", "warning",
                "No CSRF protection detected for Flask app",
                1,
                "Flask app has mutating routes (POST/PUT/DELETE) but no "
                "CSRFProtect found.",
                "Add Flask-WTF CSRFProtect or equivalent.",
            )

    def _check_sql_in_routes(self, tree: ast.Module) -> None:
        """R05: Raw SQL queries in route handlers."""
        route_funcs = {r.handler for r in self.routes}

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if node.name not in route_funcs:
                continue

            # Look for raw SQL patterns
            for child in ast.walk(node):
                if isinstance(child, ast.Call):
                    call_name = _get_call_name(child)
                    if call_name and any(kw in call_name for kw in
                                         ("execute", "raw", "executemany")):
                        # Check if SQL contains f-string or format
                        for arg in child.args:
                            if isinstance(arg, ast.JoinedStr):
                                self._add(
                                    "R05", "critical",
                                    f"SQL injection risk in {node.name}(): "
                                    f"f-string in {call_name}()",
                                    child.lineno,
                                    "User input may be interpolated into SQL. "
                                    "Use parameterized queries.",
                                    "Use cursor.execute('SELECT * FROM x WHERE id = %s', (id,))",
                                )
                            elif isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mod):
                                self._add(
                                    "R05", "critical",
                                    f"SQL injection risk in {node.name}(): "
                                    f"% formatting in {call_name}()",
                                    child.lineno,
                                    "String formatting in SQL query.",
                                    "Use parameterized queries instead.",
                                )
                            elif isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
                                self._add(
                                    "R05", "critical",
                                    f"SQL injection risk in {node.name}(): "
                                    f"string concat in {call_name}()",
                                    child.lineno,
                                    "String concatenation in SQL query.",
                                    "Use parameterized queries.",
                                )

    def _check_secrets_in_source(self) -> None:
        """R06: Hardcoded secrets in source."""
        for pattern, label in SECRET_PATTERNS:
            for match in re.finditer(pattern, self.source):
                line_num = self.source[:match.start()].count("\n") + 1
                self._add(
                    "R06", "critical",
                    f"Hardcoded {label} detected",
                    line_num,
                    "Secrets should never be in source code.",
                    "Use environment variables or a secrets manager.",
                )

    def _check_file_upload(self, tree: ast.Module) -> None:
        """R07: File upload without validation."""
        route_funcs = {r.handler for r in self.routes}

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if node.name not in route_funcs:
                continue

            has_upload = False
            has_validation = False

            for child in ast.walk(node):
                # Detect file access patterns
                if isinstance(child, ast.Attribute):
                    if child.attr in ("filename", "file", "files", "upload"):
                        has_upload = True
                    if child.attr in ("secure_filename", "allowed_file",
                                       "content_type", "mimetype"):
                        has_validation = True

                if isinstance(child, ast.Call):
                    call_name = _get_call_name(child)
                    if call_name and any(kw in call_name for kw in
                                         ("save", "write", "upload")):
                        has_upload = True
                    if call_name and "secure_filename" in (call_name or ""):
                        has_validation = True

            if has_upload and not has_validation:
                self._add(
                    "R07", "warning",
                    f"File upload without validation in {node.name}()",
                    node.lineno,
                    "File upload detected but no filename validation found.",
                    "Use werkzeug.utils.secure_filename() and validate "
                    "file extensions/MIME types.",
                )

    def _check_error_exposure(self, tree: ast.Module) -> None:
        """R08: Exception details exposed to users."""
        route_funcs = {r.handler for r in self.routes}

        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if node.name not in route_funcs:
                continue

            for child in ast.walk(node):
                if isinstance(child, ast.ExceptHandler):
                    # Check if exception is returned directly
                    for stmt in child.body:
                        if isinstance(stmt, ast.Return):
                            if isinstance(stmt.value, ast.Call):
                                for arg in stmt.value.args:
                                    if isinstance(arg, ast.JoinedStr):
                                        # f-string with exception in return
                                        self._add(
                                            "R08", "warning",
                                            f"Exception details may be exposed in {node.name}()",
                                            stmt.lineno,
                                            "Exception information in response "
                                            "can leak implementation details.",
                                            "Return generic error messages to users.",
                                        )
                                    if isinstance(arg, ast.Call):
                                        name = _get_call_name(arg)
                                        if name and "str" == name:
                                            self._add(
                                                "R08", "info",
                                                f"str(exception) in response in {node.name}()",
                                                stmt.lineno,
                                                "Converting exceptions to strings in "
                                                "responses may leak details.",
                                            )

    def _check_dangerous_methods(self) -> None:
        """R09: DELETE/PUT methods without authentication."""
        for route in self.routes:
            if route.has_auth:
                continue
            methods = route.method.split(",")
            for m in methods:
                m = m.strip()
                if m in ("DELETE", "PUT", "PATCH"):
                    self._add(
                        "R09", "critical",
                        f"Unprotected {m} route: {route.path}",
                        route.line,
                        f"{m} methods modify data and should require authentication.",
                        "Add authentication decorator.",
                    )

    def _check_missing_rate_limit(self) -> None:
        """R10: Auth endpoints without rate limiting."""
        auth_path_patterns = [
            r'/login', r'/signin', r'/auth', r'/register',
            r'/signup', r'/token', r'/api/token',
            r'/password', r'/reset', r'/forgot',
        ]
        for route in self.routes:
            if route.has_rate_limit:
                continue
            for pattern in auth_path_patterns:
                if re.search(pattern, route.path, re.IGNORECASE):
                    self._add(
                        "R10", "warning",
                        f"Auth endpoint without rate limiting: {route.path}",
                        route.line,
                        "Authentication endpoints are targets for brute force. "
                        "Rate limiting is essential.",
                        "Add rate limiting (e.g., flask-limiter, slowapi).",
                    )
                    break

    def _check_wildcard_routes(self) -> None:
        """R11: Overly broad route patterns."""
        for route in self.routes:
            if route.path in ("/<path:path>", "/{path:path}", "/<path>"):
                self._add(
                    "R11", "warning",
                    f"Wildcard catch-all route: {route.path}",
                    route.line,
                    "Catch-all routes can accidentally expose internal endpoints.",
                    "Use specific route patterns instead.",
                )

    def _check_security_headers(self, tree: ast.Module) -> None:
        """R12: Missing security headers configuration."""
        source_lower = self.source.lower()

        # Only check if this looks like a main app file
        if not any(kw in source_lower for kw in
                   ("app = flask", "app = fastapi", "application",
                    "create_app", "app.run")):
            return

        # Check for security headers middleware/config
        has_security_headers = any(kw in source_lower for kw in (
            "talisman", "secure_headers", "securityheaders",
            "x-content-type-options", "x-frame-options",
            "strict-transport-security", "content-security-policy",
            "helmet", "cors",
        ))

        if not has_security_headers and self.routes:
            self._add(
                "R12", "info",
                "No security headers configuration detected",
                1,
                "Consider adding security headers (CSP, X-Frame-Options, "
                "HSTS, X-Content-Type-Options).",
                "Use flask-talisman (Flask) or add middleware (FastAPI).",
            )


# ── Project scanner ──────────────────────────────────────────────────────────

IGNORE_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", ".mypy_cache", ".pytest_cache",
    ".tox", ".nox", ".eggs", "node_modules", ".venv", "venv",
    "env", ".env", "build", "dist", ".ruff_cache",
}


def find_python_files(root: Path) -> list[Path]:
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS and not d.startswith(".")]
        for f in filenames:
            if f.endswith(".py"):
                files.append(Path(dirpath) / f)
    files.sort()
    return files


def scan_project(path: str, severity_filter: str | None = None) -> Report:
    root = Path(path).resolve()
    report = Report(path=str(root))

    if root.is_file():
        files = [root]
    elif root.is_dir():
        files = find_python_files(root)
    else:
        print(f"Error: {root} not found", file=sys.stderr)
        sys.exit(1)

    for filepath in files:
        try:
            source = filepath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        try:
            tree = ast.parse(source, filename=str(filepath))
        except SyntaxError:
            continue

        rel_path = str(filepath.relative_to(root)) if root.is_dir() else filepath.name
        routes, framework = extract_routes(tree, source)

        report.files_scanned += 1

        if not routes and not framework:
            continue

        report.files_with_routes += 1
        report.total_routes += len(routes)

        auditor = RouteAuditor(rel_path, source, routes, framework)
        findings = auditor.audit()

        if severity_filter:
            sev_order = {"critical": 0, "warning": 1, "info": 2}
            min_level = sev_order.get(severity_filter, 2)
            findings = [f for f in findings if sev_order.get(f.severity, 2) <= min_level]

        report.results.append(FileResult(
            path=rel_path, routes=routes,
            findings=findings, framework=framework,
        ))

    return report


# ── Output formatting ────────────────────────────────────────────────────────

SEVERITY_COLORS = {"critical": "\033[91m", "warning": "\033[93m", "info": "\033[90m"}
SEVERITY_ICONS = {"critical": "🔴", "warning": "🟡", "info": "⚪"}
GRADE_COLORS = {"A+": "\033[92m", "A": "\033[92m", "B": "\033[93m", "C": "\033[93m", "D": "\033[91m", "F": "\033[91m"}
RESET = "\033[0m"

RULE_DESCRIPTIONS = {
    "R01": "Missing auth on sensitive route",
    "R02": "Debug mode enabled",
    "R03": "CORS misconfiguration (wildcard)",
    "R04": "Missing CSRF protection",
    "R05": "SQL injection in route handler",
    "R06": "Hardcoded secret",
    "R07": "File upload without validation",
    "R08": "Exception details exposed",
    "R09": "Unprotected dangerous HTTP method",
    "R10": "Auth endpoint without rate limiting",
    "R11": "Wildcard catch-all route",
    "R12": "Missing security headers",
}


def format_text(report: Report, verbose: bool = False) -> str:
    lines = []
    lines.append("")
    lines.append(f"  routeaudit — Web Framework Route Security Auditor")
    lines.append(f"  {'─' * 52}")
    lines.append(f"  Project: {report.path}")
    lines.append("")

    color = GRADE_COLORS.get(report.grade, "")
    lines.append(f"  Score: {color}{report.score}/100 ({report.grade}){RESET}")
    lines.append(f"  Routes: {report.total_routes} found in "
                 f"{report.files_with_routes} files "
                 f"({report.files_scanned} scanned)")
    lines.append(f"  Findings: {report.total_findings} "
                 f"({report.critical_count} critical, "
                 f"{report.warning_count} warnings)")
    lines.append("")

    if report.total_findings == 0:
        if report.total_routes == 0:
            lines.append(f"  ℹ️  No web routes detected in this project.")
        else:
            lines.append(f"  ✅ No security issues found!")
        lines.append("")
        return "\n".join(lines)

    for result in report.results:
        if not result.findings and not verbose:
            continue

        fw = f" [{result.framework}]" if result.framework else ""
        lines.append(f"  📄 {result.path}{fw}")

        if verbose and result.routes:
            for r in result.routes:
                auth = "🔒" if r.has_auth else "🔓"
                lines.append(f"    {auth} {r.method:>6} {r.path} → {r.handler}()")

        for f in sorted(result.findings, key=lambda x: x.line):
            icon = SEVERITY_ICONS.get(f.severity, "⚪")
            sev_color = SEVERITY_COLORS.get(f.severity, "")
            lines.append(f"    {icon} {sev_color}L{f.line:>4} [{f.rule}] {f.message}{RESET}")
            if verbose:
                if f.detail:
                    lines.append(f"         {f.detail}")
                if f.fix:
                    lines.append(f"         💡 {f.fix}")
        lines.append("")

    # Rule summary
    rule_counts: dict[str, int] = {}
    for r in report.results:
        for f in r.findings:
            rule_counts[f.rule] = rule_counts.get(f.rule, 0) + 1

    if rule_counts:
        lines.append(f"  Rules:")
        lines.append(f"  {'─' * 45}")
        for rule, count in sorted(rule_counts.items()):
            desc = RULE_DESCRIPTIONS.get(rule, "Unknown")
            lines.append(f"    {rule}: {count}× — {desc}")
        lines.append("")

    return "\n".join(lines)


def format_json(report: Report) -> str:
    data = {
        "path": report.path,
        "score": report.score,
        "grade": report.grade,
        "total_routes": report.total_routes,
        "files_scanned": report.files_scanned,
        "files_with_routes": report.files_with_routes,
        "total_findings": report.total_findings,
        "files": [],
    }
    for r in report.results:
        if r.findings or r.routes:
            data["files"].append({
                "path": r.path,
                "framework": r.framework,
                "routes": [
                    {"path": rt.path, "method": rt.method,
                     "handler": rt.handler, "has_auth": rt.has_auth}
                    for rt in r.routes
                ],
                "findings": [
                    {"rule": f.rule, "severity": f.severity,
                     "message": f.message, "line": f.line,
                     "detail": f.detail, "fix": f.fix}
                    for f in r.findings
                ],
            })
    return json.dumps(data, indent=2)


# ── CLI ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        prog="routeaudit",
        description="Python web framework route security auditor — find "
                    "missing auth, CORS issues, SQL injection, and more",
    )
    parser.add_argument("path", nargs="?", default=".",
                        help="Python file or project directory")
    parser.add_argument("--severity", "-s",
                        choices=["critical", "warning", "info"],
                        help="Minimum severity")
    parser.add_argument("--json", "-j", action="store_true",
                        help="JSON output")
    parser.add_argument("--check", "-c", type=float, metavar="THRESHOLD",
                        help="CI gate threshold")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Show details and routes")
    parser.add_argument("--version", "-V", action="version",
                        version=f"routeaudit {VERSION}")

    args = parser.parse_args()
    report = scan_project(args.path, severity_filter=args.severity)

    if args.json:
        print(format_json(report))
    else:
        print(format_text(report, verbose=args.verbose))

    if args.check is not None:
        if report.score < args.check:
            print(f"  ❌ Score {report.score} below threshold {args.check}", file=sys.stderr)
            sys.exit(1)
        else:
            print(f"  ✅ Score {report.score} meets threshold {args.check}", file=sys.stderr)


if __name__ == "__main__":
    main()
