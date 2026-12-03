import sqlite3
import subprocess
from flask import Flask, request, render_template_string

app = Flask(__name__)
app.config["SECRET_KEY"] = "dev-secret-key-12345"  # Hardcoded secret


def get_db():
    conn = sqlite3.connect("notes.db")
    return conn


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # SQL Injection via string formatting and plaintext password comparison
    query = f"SELECT id, role FROM users WHERE username = '{username}' AND password = '{password}'"
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(query)
    user = cursor.fetchone()
    conn.close()

    if user:
        return {"status": "authenticated", "role": user[1]}
    return {"status": "denied"}, 401


@app.route("/search")
def search():
    q = request.args.get("q", "")
    # Reflected XSS via dynamic template string with unescaped user input
    template = f"<h2>Search results for: {q}</h2>"
    return render_template_string(template)


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # OS Command Injection via shell=True and string formatting
    cmd = f"ping -c 1 {host}"
    output = subprocess.check_output(cmd, shell=True, text=True)
    return f"<pre>{output}</pre>"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)