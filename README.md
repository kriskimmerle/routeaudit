# routeaudit

**Python Web Framework Route Security Auditor** — zero-dependency static analysis that scans Flask, FastAPI, and Django routes for security issues.

## Why?

- Bandit checks general Python security but doesn't understand routes
- OWASP ZAP and Burp Suite are runtime scanners, not static analysis
- `pyt` (Python Security Tool) is archived and unmaintained
- No zero-dep tool audits web routes specifically for missing auth, CORS, CSRF, etc.

## Installation

```bash
python routeaudit.py /path/to/project
# or
pip install .
routeaudit /path/to/project
```

## Usage

```bash
routeaudit .                    # Scan project
routeaudit app.py --verbose     # Show routes + details
routeaudit . --severity critical # Only critical issues
routeaudit . --json             # JSON output
routeaudit . --check 80         # CI gate
```

## What It Detects

| Rule | Severity | Description |
|------|----------|-------------|
| R01 | 🔴 Critical | Sensitive routes without authentication (admin, users, payments, settings) |
| R02 | 🔴 Critical | Debug mode enabled (`app.run(debug=True)`) |
| R03 | 🔴 Critical | CORS wildcard (`origins="*"`) |
| R04 | 🟡 Warning | Missing CSRF protection (Flask with POST/PUT/DELETE routes) |
| R05 | 🔴 Critical | SQL injection in route handlers (f-strings/format in execute()) |
| R06 | 🔴 Critical | Hardcoded secrets (API keys, passwords, database URLs) |
| R07 | 🟡 Warning | File upload without filename validation |
| R08 | 🟡 Warning | Exception details exposed in responses |
| R09 | 🔴 Critical | DELETE/PUT/PATCH routes without authentication |
| R10 | 🟡 Warning | Auth endpoints (login, register) without rate limiting |
| R11 | 🟡 Warning | Wildcard catch-all routes |
| R12 | ⚪ Info | Missing security headers configuration |

## Supported Frameworks

- **Flask** — `@app.route()`, `@bp.route()`, blueprint patterns
- **FastAPI** — `@app.get()`, `@router.post()`, `Depends()` auth detection
- **Django** — framework detection (URL pattern analysis coming soon)

## Example

```
  routeaudit — Web Framework Route Security Auditor
  ────────────────────────────────────────────────────
  Score: 1.0/100 (F)
  Routes: 7 found in 1 files

  📄 app.py [flask]
    🔓    GET /admin/dashboard → admin_dashboard()
    🔓 DELETE /api/users/<id> → delete_user()
    🔴 L  21 [R01] Sensitive route without auth: GET /admin/dashboard
    🔴 L  27 [R09] Unprotected DELETE route: /api/users/<id>
    🔴 L  35 [R05] SQL injection risk in get_users()
    🔴 L  66 [R02] Debug mode enabled in app.run()
```

## CI Integration

```yaml
- name: Route Security Audit
  run: python routeaudit.py . --check 80
```

## Requirements

- Python 3.9+
- Zero dependencies

## License

MIT
