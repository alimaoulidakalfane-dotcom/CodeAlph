import html
import http.server
import socketserver
import threading
import webbrowser
from urllib.parse import parse_qs

PORT = 8765

TRAINING_DATA = {
    "title": "Task 2: Phishing & Social Engineering Awareness",
    "subtitle": "Interactive cybersecurity training module — Detection, real-world examples, and quiz",
    "modules": [
        {
            "id": "recognize",
            "badge": "Module 01 • Detection",
            "title": "Recognizing Phishing Emails and Fake Websites",
            "summary": (
                "Attackers impersonate trusted brands and people to steal credentials, "
                "financial data, or deliver malware."
            ),
            "points": [
                {
                    "heading": "Deceptive Sender Addresses and Reply-To",
                    "detail": (
                        "Check the actual domain after '@' (e.g., security@bank-verify-support.com "
                        "instead of @bank.com) and inspect whether the Reply-To address differs."
                    ),
                },
                {
                    "heading": "Malicious Links and Typosquatting",
                    "detail": (
                        "Always hover over links before clicking. Watch for subtle misspellings "
                        "(micr0soft.com, g00gle-login.net) or deceptive subdomains "
                        "(https://login.company.com.attacker.ru)."
                    ),
                },
                {
                    "heading": "Fake Websites (Lookalike Login Pages)",
                    "detail": (
                        "A padlock or HTTPS does not prove a site is legitimate—attackers can easily "
                        "obtain free TLS certificates. Verify the root domain and avoid logging in "
                        "from links inside messages."
                    ),
                },
                {
                    "heading": "Suspicious Attachments and Requests",
                    "detail": (
                        "Be cautious with urgent invoices, archive files (.zip, .iso), documents "
                        "asking to enable macros, or prompts to sign in with your email account."
                    ),
                },
            ],
        },
        {
            "id": "social_engineering",
            "badge": "Module 02 • Psychology",
            "title": "Social Engineering Tactics Used by Attackers",
            "summary": (
                "Phishing targets human emotions, urgency, and habits before relying on technical tricks."
            ),
            "points": [
                {
                    "heading": "Artificial Urgency and Time Pressure",
                    "detail": (
                        "Statements like 'Your account will be suspended in 2 hours' push you to "
                        "act quickly before verifying details."
                    ),
                },
                {
                    "heading": "Authority and Fear",
                    "detail": (
                        "Impersonating executives, HR, IT support, banks, or tax agencies to create "
                        "intimidation or rapid compliance."
                    ),
                },
                {
                    "heading": "Greed, Rewards, or Curiosity",
                    "detail": (
                        "Fake bonuses, refunds, job offers, or alerts such as 'Someone shared a "
                        "confidential file with you.'"
                    ),
                },
                {
                    "heading": "Pretexting and Spear Phishing",
                    "detail": (
                        "Crafting a believable story using public details (LinkedIn, social media, "
                        "data leaks) to target a specific person or organization."
                    ),
                },
            ],
        },
        {
            "id": "best_practices",
            "badge": "Module 03 • Defense",
            "title": "Best Practices to Avoid Falling Victim",
            "summary": (
                "Simple habits significantly reduce the risk of account compromise."
            ),
            "points": [
                {
                    "heading": "Enable Multi-Factor Authentication (MFA / FIDO2)",
                    "detail": (
                        "Prefer hardware security keys (FIDO2/WebAuthn) or authenticator apps "
                        "over SMS codes whenever possible."
                    ),
                },
                {
                    "heading": "Verify Out-of-Band",
                    "detail": (
                        "If you receive an urgent request for a wire transfer, password reset, or "
                        "sensitive info, confirm via a known, trusted phone number or channel."
                    ),
                },
                {
                    "heading": "Use Bookmarks or Official Portals",
                    "detail": (
                        "Open a new tab and use saved bookmarks or type the official address instead "
                        "of clicking links in emails or texts."
                    ),
                },
                {
                    "heading": "Use a Password Manager and Report Suspicious Messages",
                    "detail": (
                        "A password manager will not autofill credentials on a spoofed domain. "
                        "Report suspicious emails using your email client's report button or IT team."
                    ),
                },
            ],
        },
    ],
    "examples": [
        {
            "tag": "Example 1 • Fake IT Support / Urgency",
            "channel": "Email",
            "sender": "IT Helpdesk <password-security-team@outlook-support-alert.com>",
            "subject": "ACTION REQUIRED: Your Password Will Expire in 30 Minutes",
            "body": (
                "Hello, your email password is set to expire today at 5:00 PM. "
                "Click here to keep your current password: https://auth-portal-hr-update.com/login"
            ),
            "red_flags": [
                "External domain (outlook-support-alert.com) instead of your organization's official domain.",
                "Artificial 30-minute deadline designed to rush your click.",
                "Lookalike URL mimicking an internal login portal.",
            ],
        },
        {
            "tag": "Example 2 • Smishing / Delivery Fee",
            "channel": "SMS",
            "sender": "+1 (555) 019-2834",
            "subject": "Package Delivery Notice",
            "body": (
                "Your parcel is on hold due to an unpaid $2.99 customs fee. "
                "Pay now to reschedule: http://parcel-tracking-express.info/pay"
            ),
            "red_flags": [
                "Small fee ($2.99) meant to look harmless while harvesting credit card details.",
                "Unusual top-level domain (.info) and non-official tracking link.",
            ],
        },
        {
            "tag": "Example 3 • Spear Phishing / Executive Impersonation",
            "channel": "Email / Chat",
            "sender": "Claire Martin <c.martin.exec@gmail.com>",
            "subject": "Confidential request — urgent payment",
            "body": (
                "Are you around? I'm in a client meeting and need an urgent vendor payment "
                "sent before 4:00 PM. Please keep this quiet for now."
            ),
            "red_flags": [
                "Personal @gmail.com address impersonating a manager or executive.",
                "Request for secrecy ('keep this quiet') to prevent colleagues from flagging it.",
            ],
        },
    ],
    "quiz": [
        {
            "id": "q1",
            "question": "You receive an email claiming to be from your bank with a link to 'https://bank-security.customer-login-check.com'. What is the right assessment?",
            "options": [
                "It is safe because it contains 'bank' and uses HTTPS.",
                "The root domain is 'customer-login-check.com', which is a strong red flag for a deceptive/phishing link.",
                "You should click it and enter a fake password to test if it works.",
            ],
            "answer": 1,
            "explanation": "The main domain sits right before the first '/' ('customer-login-check.com'), not inside subdomains or added keywords.",
        },
        {
            "id": "q2",
            "question": "Which social engineering tactic is used when an attacker threatens to lock an account within 1 hour?",
            "options": [
                "Artificial urgency to reduce careful checking",
                "Network segmentation",
                "End-to-end encryption",
            ],
            "answer": 0,
            "explanation": "Creating artificial urgency or fear pressures victims into acting fast without verifying whether the message is real.",
        },
        {
            "id": "q3",
            "question": "Someone claiming to be a manager asks for an urgent payment or access code by message. What should you do?",
            "options": [
                "Complete it immediately so work isn't delayed",
                "Reply to the same email thread to ask for confirmation",
                "Verify through a separate, trusted channel (such as a known phone number or official internal directory)",
            ],
            "answer": 2,
            "explanation": "Out-of-band verification using an already trusted contact channel helps catch impersonation.",
        },
        {
            "id": "q4",
            "question": "Why isn't a padlock or HTTPS in your browser enough to guarantee a website is legitimate?",
            "options": [
                "Because HTTPS disables antivirus protection",
                "Because attackers can also get an HTTPS certificate for a fake website",
                "Because HTTPS is never used on malicious sites",
            ],
            "answer": 1,
            "explanation": "HTTPS encrypts traffic between your browser and the server, but it does not stop an attacker from running a fake site with its own certificate.",
        },
    ],
}


def render_page(submitted_answers=None):
    submitted_answers = submitted_answers or {}
    esc = html.escape

    modules_html = []
    for mod in TRAINING_DATA["modules"]:
        items_html = "".join(
            f"""
            <div class="card-item">
                <h4>{esc(pt["heading"])}</h4>
                <p>{esc(pt["detail"])}</p>
            </div>
            """
            for pt in mod["points"]
        )
        modules_html.append(
            f"""
            <section id="{esc(mod["id"])}" class="panel">
                <span class="badge">{esc(mod["badge"])}</span>
                <h2>{esc(mod["title"])}</h2>
                <p class="lead">{esc(mod["summary"])}</p>
                <div class="grid-2">{items_html}</div>
            </section>
            """
        )

    examples_html = []
    for ex in TRAINING_DATA["examples"]:
        flags_html = "".join(f"<li>{esc(flag)}</li>" for flag in ex["red_flags"])
        examples_html.append(
            f"""
            <div class="example-card">
                <div class="example-top">
                    <span class="badge">{esc(ex["tag"])}</span>
                    <span class="channel">{esc(ex["channel"])}</span>
                </div>
                <div class="meta"><strong>Sender:</strong> <code>{esc(ex["sender"])}</code></div>
                <div class="meta"><strong>Subject:</strong> {esc(ex["subject"])}</div>
                <blockquote class="msg-box">{esc(ex["body"])}</blockquote>
                <div class="flags-title">Red Flags:</div>
                <ul class="flags-list">{flags_html}</ul>
            </div>
            """
        )

    score = 0
    total = len(TRAINING_DATA["quiz"])
    quiz_blocks = []
    has_submission = len(submitted_answers) > 0

    for idx, q in enumerate(TRAINING_DATA["quiz"], start=1):
        qid = q["id"]
        correct_idx = q["answer"]
        user_choice = submitted_answers.get(qid)
        is_correct = user_choice is not None and str(user_choice) == str(correct_idx)
        if is_correct:
            score += 1

        options_html = []
        for opt_i, opt_text in enumerate(q["options"]):
            checked = "checked" if str(user_choice) == str(opt_i) else ""
            opt_class = ""
            if has_submission:
                if opt_i == correct_idx:
                    opt_class = "opt-correct"
                elif str(user_choice) == str(opt_i):
                    opt_class = "opt-wrong"
            options_html.append(
                f"""
                <label class="option {opt_class}">
                    <input type="radio" name="{esc(qid)}" value="{opt_i}" {checked} required>
                    <span>{esc(opt_text)}</span>
                </label>
                """
            )

        feedback_html = ""
        if has_submission:
            status_text = "Correct!" if is_correct else "Review this:"
            status_cls = "fb-ok" if is_correct else "fb-ko"
            feedback_html = (
                f'<div class="feedback {status_cls}">'
                f"<strong>{status_text}</strong> {esc(q['explanation'])}"
                f"</div>"
            )

        quiz_blocks.append(
            f"""
            <div class="quiz-card">
                <div class="q-num">Question {idx} / {total}</div>
                <h3>{esc(q["question"])}</h3>
                <div class="options">{''.join(options_html)}</div>
                {feedback_html}
            </div>
            """
        )

    score_banner = ""
    if has_submission:
        pct = int((score / total) * 100)
        msg = (
            "Great phishing awareness instincts!"
            if pct >= 75
            else "Good start! Review the red flags above and try the quiz again."
        )
        score_banner = (
            f'<div class="score-banner">'
            f"<strong>Score: {score} / {total} ({pct}%)</strong> — {esc(msg)}"
            f"</div>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(TRAINING_DATA["title"])}</title>
<style>
  :root {{
    --bg: #0b1020;
    --surface: #121930;
    --surface-2: #182240;
    --text: #eef2ff;
    --muted: #a5b4fc;
    --accent: #38bdf8;
    --accent-2: #22c55e;
    --danger: #f87171;
    --border: rgba(148, 163, 184, 0.18);
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: Segoe UI, Roboto, Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.55;
  }}
  header {{
    background: linear-gradient(135deg, #0f172a, #1e293b);
    border-bottom: 1px solid var(--border);
    padding: 2rem 1.25rem;
  }}
  .container {{ max-width: 980px; margin: 0 auto; }}
  h1 {{ margin: 0.4rem 0; font-size: 1.85rem; }}
  .subtitle {{ color: var(--muted); margin: 0; }}
  nav {{
    display: flex; flex-wrap: wrap; gap: 0.6rem;
    margin-top: 1.25rem;
  }}
  nav a {{
    color: var(--text); text-decoration: none; font-size: 0.9rem;
    padding: 0.45rem 0.8rem; border-radius: 8px;
    background: var(--surface-2); border: 1px solid var(--border);
  }}
  nav a:hover {{ border-color: var(--accent); }}
  .panel {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 1.5rem;
    margin: 1.5rem 0;
  }}
  .badge {{
    display: inline-block;
    font-size: 0.78rem;
    font-weight: 600;
    color: var(--accent);
    background: rgba(56, 189, 248, 0.12);
    padding: 0.25rem 0.6rem;
    border-radius: 999px;
  }}
  .lead {{ color: var(--muted); margin-top: 0.35rem; }}
  .grid-2 {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 1rem;
    margin-top: 1rem;
  }}
  .card-item {{
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 1rem;
  }}
  .card-item h4 {{ margin: 0 0 0.4rem; color: #f8fafc; }}
  .card-item p {{ margin: 0; font-size: 0.93rem; color: #cbd5e1; }}
  .example-card {{
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 1.1rem;
    margin-top: 1rem;
  }}
  .example-top {{
    display: flex; justify-content: space-between; align-items: center;
    gap: 0.5rem; margin-bottom: 0.6rem;
  }}
  .channel {{ font-size: 0.82rem; color: var(--muted); font-weight: 600; }}
  .meta {{ font-size: 0.9rem; margin: 0.25rem 0; }}
  code {{
    background: rgba(15, 23, 42, 0.8);
    padding: 0.15rem 0.4rem;
    border-radius: 5px;
    color: #7dd3fc;
    word-break: break-all;
  }}
  .msg-box {{
    margin: 0.75rem 0;
    padding: 0.8rem 1rem;
    border-left: 3px solid var(--accent);
    background: rgba(15, 23, 42, 0.65);
    border-radius: 0 8px 8px 0;
    color: #e2e8f0;
  }}
  .flags-title {{ font-weight: 600; font-size: 0.92rem; color: #fca5a5; }}
  .flags-list {{ margin: 0.35rem 0 0; padding-left: 1.2rem; color: #fecaca; font-size: 0.92rem; }}
  .quiz-card {{
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 1.1rem;
    margin-top: 1rem;
  }}
  .q-num {{ font-size: 0.8rem; color: var(--muted); font-weight: 600; }}
  .quiz-card h3 {{ margin: 0.35rem 0 0.8rem; font-size: 1.05rem; }}
  .options {{ display: flex; flex-direction: column; gap: 0.5rem; }}
  .option {{
    display: flex; align-items: flex-start; gap: 0.6rem;
    padding: 0.6rem 0.75rem;
    border-radius: 8px;
    background: rgba(15, 23, 42, 0.55);
    border: 1px solid transparent;
    cursor: pointer;
    font-size: 0.94rem;
  }}
  .opt-correct {{ border-color: var(--accent-2); background: rgba(34, 197, 94, 0.14); }}
  .opt-wrong {{ border-color: var(--danger); background: rgba(248, 113, 113, 0.14); }}
  .feedback {{
    margin-top: 0.75rem;
    padding: 0.65rem 0.85rem;
    border-radius: 8px;
    font-size: 0.92rem;
  }}
  .fb-ok {{ background: rgba(34, 197, 94, 0.15); color: #bbf7d0; }}
  .fb-ko {{ background: rgba(248, 113, 113, 0.15); color: #fecaca; }}
  .score-banner {{
    background: rgba(56, 189, 248, 0.16);
    border: 1px solid var(--accent);
    padding: 0.9rem 1.1rem;
    border-radius: 10px;
    margin-top: 1rem;
    font-size: 1rem;
  }}
  button {{
    margin-top: 1.2rem;
    background: var(--accent);
    color: #061224;
    border: none;
    padding: 0.7rem 1.3rem;
    border-radius: 8px;
    font-weight: 700;
    cursor: pointer;
    font-size: 0.95rem;
  }}
  button:hover {{ filter: brightness(1.08); }}
</style>
</head>
<body>
<header>
  <div class="container">
    <span class="badge">CYBERSECURITY • INTERACTIVE TRAINING</span>
    <h1>{esc(TRAINING_DATA["title"])}</h1>
    <p class="subtitle">{esc(TRAINING_DATA["subtitle"])}</p>
    <nav>
      <a href="#recognize">1. Recognize Phishing</a>
      <a href="#social_engineering">2. Social Engineering</a>
      <a href="#best_practices">3. Best Practices</a>
      <a href="#examples">4. Real-World Examples</a>
      <a href="#quiz">5. Interactive Quiz</a>
    </nav>
  </div>
</header>

<main class="container">
  {''.join(modules_html)}

  <section id="examples" class="panel">
    <span class="badge">Module 04 • Case Studies</span>
    <h2>Real-World Phishing Examples</h2>
    <p class="lead">Review the technical and psychological indicators in each scenario.</p>
    {''.join(examples_html)}
  </section>

  <section id="quiz" class="panel">
    <span class="badge">Module 05 • Assessment</span>
    <h2>Interactive Awareness Quiz</h2>
    <p class="lead">Choose one option per question, then click "Submit Quiz".</p>
    {score_banner}
    <form method="POST" action="/#quiz">
      {''.join(quiz_blocks)}
      <button type="submit">Submit Quiz</button>
    </form>
  </section>
</main>
</body>
</html>"""


class PhishingHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = render_page().encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw_data = self.rfile.read(length).decode("utf-8", errors="replace")
        parsed = parse_qs(raw_data)
        submitted = {k: v[0] for k, v in parsed.items() if v}

        body = render_page(submitted_answers=submitted).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


def main():
    url = f"http://127.0.0.1:{PORT}/"
    with socketserver.TCPServer(("127.0.0.1", PORT), PhishingHandler) as httpd:
        print(f"Interactive module running at: {url}")
        print("Press Ctrl+C in the terminal to stop the server.")
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nServer stopped.")


if __name__ == "__main__":
    main()