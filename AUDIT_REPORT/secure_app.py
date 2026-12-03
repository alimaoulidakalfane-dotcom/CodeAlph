import os
import re
import sqlite3
import subprocess
from flask import Flask, request, render_template_string
from werkzeug.security import check_password_hash

app = Flask(__name__)

# Load secret from environment in production; generate ephemeral fallback for local dev
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or os.urandom(32)

HOST_PATTERN = re.compile(r"^[a-zA-Z0-9.-]{1,253}$")
SAFE_SEARCH_TEMPLATE = "<h2>Search results for: {{ q }}</h2>"
SAFE_PING_TEMPLATE = "<pre>{{ out }}</pre>"


def get_db():
    conn = sqlite3.connect("notes.db")
    return conn


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    if not username or not password:
        return {"status": "denied"}, 401

    # Parameterized query prevents SQL injection
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "SELECT password_hash, role FROM users WHERE username = ?",
        (username,),
    )
    row = cursor.fetchone()
    conn.close()

    # Verify salted password hash rather than comparing plaintext passwords
    if row and check_password_hash(row[0], password):
        return {"status": "authenticated", "role": row[1]}
    return {"status": "denied"}, 401


@app.route("/search")
def search():
    q = request.args.get("q", "")[:100]
    # Static template with Jinja2 auto-escaping prevents XSS
    return render_template_string(SAFE_SEARCH_TEMPLATE, q=q)


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1").strip()
    if not HOST_PATTERN.match(host):
        return {"error": "Invalid host format"}, 400

    try:
        # Passing an argument list with shell=False prevents command injection
        result = subprocess.run(
            ["ping", "-c", "1", host],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return render_template_string(SAFE_PING_TEMPLATE, out=result.stdout)
    except subprocess.TimeoutExpired:
        return {"error": "Ping timed out"}, 504


if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host="127.0.0.1", port=5000, debug=debug_mode)