# Secure Coding Review Report — Task 3

## 1. Scope & Methodology

- **Target Application**: Sample Flask web service (`vulnerable_app.py`) handling authentication (`/login`), search display (`/search`), and network diagnostics (`/ping`).
- **Review Methods**:
  - **Manual Code Review**: Source-to-sink data flow tracing across user inputs (`request.form`, `request.args`), database queries, template rendering, and system commands.
  - **Static Application Security Testing (SAST)**: Automated scanning using `Bandit`:
    ```bash
    pip install bandit
    bandit -r vulnerable_app.py
    ```

## 2. Findings & Remediation

### V-01: SQL Injection & Plaintext Passwords (Critical)
- **Location**: `login()` in `vulnerable_app.py`
- **Issue**: User input (`username` and `password`) is interpolated directly into a SQL string (`f"SELECT ... WHERE username = '{username}' ..."`), and passwords are stored/compared in plaintext.
- **Remediation**: Use parameterized SQL queries (`?` placeholders) and verify salted password hashes (`werkzeug.security.check_password_hash`).

### V-02: OS Command Injection (Critical)
- **Location**: `ping()` in `vulnerable_app.py`
- **Issue**: `host` is concatenated into a shell string passed to `subprocess.check_output(..., shell=True)`, allowing arbitrary command execution via shell metacharacters.
- **Remediation**: Validate `host` against a strict allowlist regex and invoke `subprocess.run(["ping", "-c", "1", host])` with `shell=False` and a timeout.

### V-03: Reflected Cross-Site Scripting / XSS (High)
- **Location**: `search()` in `vulnerable_app.py`
- **Issue**: `q` is formatted directly into a template string passed to `render_template_string()`, bypassing safe template separation.
- **Remediation**: Keep the template static and pass `q` as a template variable so Jinja2 auto-escapes HTML characters.

### V-04: Hardcoded Secret Key & Debug Mode Enabled (Medium / High)
- **Location**: `app.config["SECRET_KEY"]` and `app.run(..., debug=True)` in `vulnerable_app.py`
- **Issue**: A static secret key is committed in source code, and Flask debug mode is enabled by default.
- **Remediation**: Read `FLASK_SECRET_KEY` and `FLASK_DEBUG` from environment variables, binding to `127.0.0.1` by default.

## 3. Secure Coding Best Practices

- Treat all external inputs as untrusted; validate format, type, and length server-side.
- Enforce least privilege for database accounts, file paths, and service processes.
- Never hardcode credentials, API keys, or signing secrets in source files.
- Integrate SAST (`bandit`), dependency checks (`pip-audit`), and automated tests into CI/CD pipelines.