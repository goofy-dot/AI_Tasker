"""BrowserAI local dashboard and browser-task server.

The server binds to loopback only. Admin access uses a signed, short-lived
session cookie; write requests require a per-session CSRF token.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import threading
import time
import uuid
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv
from flask import Flask, jsonify, request, send_from_directory, session

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

app = Flask(__name__)
# A fresh signing key means sessions are invalidated whenever the local server
# restarts. The secret is never written to disk.
app.secret_key = secrets.token_bytes(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=False,  # The dashboard is local HTTP on 127.0.0.1.
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    SESSION_REFRESH_EACH_REQUEST=False,  # Absolute eight-hour login lifetime.
    MAX_CONTENT_LENGTH=16 * 1024,
)

INVITE_CODES = tuple(
    value.strip()
    for value in os.environ.get("BROWSERAI_INVITE_CODES", "").split(",")
    if value.strip()
)
ADMIN_USERNAME = os.environ.get("BROWSERAI_ADMIN_USERNAME", "admin").strip() or "admin"
ADMIN_PASSWORD = os.environ.get("BROWSERAI_ADMIN_PASSWORD", "")
ADMIN_PASSWORD_MIN_LENGTH = 12
ADMIN_PASSWORD_SALT = secrets.token_bytes(16)
ADMIN_PASSWORD_ITERATIONS = 310_000
ADMIN_PASSWORD_HASH = (
    hashlib.pbkdf2_hmac(
        "sha256",
        ADMIN_PASSWORD.encode("utf-8"),
        ADMIN_PASSWORD_SALT,
        ADMIN_PASSWORD_ITERATIONS,
    )
    if len(ADMIN_PASSWORD) >= ADMIN_PASSWORD_MIN_LENGTH
    else None
)
AGENT_ENABLED = os.environ.get("BROWSERAI_AGENT_ENABLED", "true").strip().lower() == "true"

TASKS: dict[str, dict] = {}
TASKS_LOCK = threading.Lock()
ACTIVE_LOCK = threading.Lock()
ACTIVE_TASK_ID: str | None = None
LOGIN_LOCK = threading.Lock()
LOGIN_ATTEMPTS: dict[str, dict[str, float | int]] = {}
MAX_LOGIN_ATTEMPTS = 5
LOGIN_LOCKOUT_SECONDS = 300


def constant_time_equal(left: str, right: str) -> bool:
    """Compare text values without timing leaks, including Unicode input."""
    try:
        return hmac.compare_digest(str(left).encode("utf-8"), str(right).encode("utf-8"))
    except (TypeError, UnicodeError):
        return False


def invite_is_valid() -> bool:
    supplied = request.headers.get("X-Invite-Code", "")
    if not supplied or len(supplied) > 256 or not INVITE_CODES:
        return False
    return any(constant_time_equal(supplied, code) for code in INVITE_CODES)


def ensure_csrf_token() -> str:
    token = session.get("csrf_token")
    if not isinstance(token, str) or len(token) < 32:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def request_has_csrf() -> bool:
    expected = session.get("csrf_token", "")
    supplied = request.headers.get("X-CSRF-Token", "")
    if not isinstance(expected, str) or not expected or not supplied or len(supplied) > 256:
        return False
    if not constant_time_equal(expected, supplied):
        return False

    # A token is the primary CSRF defense. Also reject a mismatched Origin
    # when the browser supplies one, and reject explicit cross-site fetches.
    origin = request.headers.get("Origin")
    if origin:
        try:
            parsed = urlsplit(origin)
            if parsed.netloc.lower() != request.host.lower():
                return False
            if parsed.scheme.lower() != request.scheme.lower():
                return False
        except ValueError:
            return False
    if request.headers.get("Sec-Fetch-Site", "").lower() == "cross-site":
        return False
    return True


def admin_is_valid() -> bool:
    return session.get("admin_authenticated") is True


def verify_admin_password(candidate: str) -> bool:
    if not isinstance(candidate, str) or ADMIN_PASSWORD_HASH is None:
        return False
    candidate_hash = hashlib.pbkdf2_hmac(
        "sha256",
        candidate.encode("utf-8"),
        ADMIN_PASSWORD_SALT,
        ADMIN_PASSWORD_ITERATIONS,
    )
    return hmac.compare_digest(candidate_hash, ADMIN_PASSWORD_HASH)


def _login_lock_remaining(client_key: str) -> int:
    now = time.monotonic()
    with LOGIN_LOCK:
        item = LOGIN_ATTEMPTS.get(client_key)
        if not item:
            return 0
        locked_until = float(item.get("locked_until", 0))
        if locked_until <= now:
            if int(item.get("failures", 0)) >= MAX_LOGIN_ATTEMPTS:
                LOGIN_ATTEMPTS.pop(client_key, None)
            return 0
        return max(1, int(locked_until - now + 0.999))


def _record_login_failure(client_key: str) -> int:
    now = time.monotonic()
    with LOGIN_LOCK:
        item = LOGIN_ATTEMPTS.setdefault(client_key, {"failures": 0, "locked_until": 0.0})
        failures = int(item.get("failures", 0)) + 1
        locked_until = now + LOGIN_LOCKOUT_SECONDS if failures >= MAX_LOGIN_ATTEMPTS else 0.0
        LOGIN_ATTEMPTS[client_key] = {"failures": failures, "locked_until": locked_until}
        # Keep the tiny local limiter bounded if the app is reused in tests.
        if len(LOGIN_ATTEMPTS) > 128:
            for key, value in list(LOGIN_ATTEMPTS.items()):
                if float(value.get("locked_until", 0)) < now - LOGIN_LOCKOUT_SECONDS:
                    LOGIN_ATTEMPTS.pop(key, None)
        return max(0, int(locked_until - now + 0.999))


def _record_login_success(client_key: str) -> None:
    with LOGIN_LOCK:
        LOGIN_ATTEMPTS.pop(client_key, None)


def _public_task_status(result: dict) -> tuple[str, str]:
    raw = str(result.get("status", "")).upper()
    mapping = {
        "SUCCESS": ("succeeded", "Task completed successfully."),
        "PARTIAL": ("partial", "Task partly completed. Review the result."),
        "REJECTED": ("rejected", "The task was blocked by a safety or validation check."),
        "FAILED": ("failed", "The task did not complete."),
    }
    return mapping.get(raw, ("failed", "The agent did not return a recognized result."))


def _public_result(result: dict) -> dict:
    """Return bounded, dashboard-safe task metadata; omit page contents."""
    public: dict = {}
    for key in ("status", "total", "completed", "failed", "rejected", "recovery_attempts"):
        value = result.get(key)
        if isinstance(value, (str, int, float, bool)) or value is None:
            public[key] = value
    commands = result.get("commands", [])
    if isinstance(commands, list):
        public["commands"] = [str(item)[:500] for item in commands[:35]]
    errors = result.get("errors", [])
    if isinstance(errors, list):
        public["errors"] = [
            {
                "type": str(item.get("type", "ERROR"))[:40],
                "error": "Step did not complete.",
            }
            for item in errors[:20]
            if isinstance(item, dict)
        ]
    return public


def run_browser_task(task_id: str, prompt: str) -> None:
    global ACTIVE_TASK_ID
    driver = None
    agent = None
    try:
        # Lazy import lets health and dashboard routes work before Selenium is ready.
        import browser_agent as agent_module
        agent = agent_module
        if not agent.validate_task(prompt):
            raise ValueError("Task is empty or exceeds the agent's 1,000-character limit.")
        with TASKS_LOCK:
            TASKS[task_id]["message"] = "Connecting to Ollama and starting an isolated browser..."
        driver = agent.start_browser()
        with TASKS_LOCK:
            TASKS[task_id]["message"] = "Planning and executing approved browser actions..."
        driver, result = agent.run_task(prompt, driver)
        if not isinstance(result, dict):
            raise RuntimeError("The browser agent returned an invalid result.")
        public_status, message = _public_task_status(result)
        public_result = _public_result(result)
        with TASKS_LOCK:
            TASKS[task_id].update(
                status=public_status,
                result=public_result,
                message=message,
            )
    except Exception as exc:
        app.logger.exception("Browser task %s failed", task_id)
        with TASKS_LOCK:
            TASKS[task_id].update(
                status="failed",
                error=f"{type(exc).__name__}: Browser task failed. Check the local server log for details.",
                message="Task failed.",
            )
    finally:
        if driver is not None:
            try:
                if agent is not None and hasattr(agent, "close_browser"):
                    agent.close_browser(driver)
                else:
                    driver.quit()
            except Exception:
                app.logger.exception("Could not close browser cleanly")
        with ACTIVE_LOCK:
            ACTIVE_TASK_ID = None


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    )
    return response


@app.get("/")
def home():
    return send_from_directory(BASE_DIR, "index.html")


@app.get("/health")
def health():
    return jsonify({"ok": True, "mode": "local"})


@app.get("/api/session")
def session_info():
    if not invite_is_valid():
        return jsonify({"error": "A valid invitation code is required."}), 401
    return jsonify({
        "csrf_token": ensure_csrf_token(),
        "admin_authenticated": admin_is_valid(),
        "admin_username": ADMIN_USERNAME,
    })


@app.post("/api/admin/login")
def admin_login():
    if not invite_is_valid():
        return jsonify({"error": "A valid invitation code is required."}), 401
    if not request_has_csrf():
        return jsonify({"error": "Security token is missing or expired. Refresh the dashboard and try again."}), 403

    client_key = request.remote_addr or "local"
    remaining = _login_lock_remaining(client_key)
    if remaining:
        return jsonify({"error": f"Too many login attempts. Try again in {remaining} seconds."}), 429

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "A username and password are required."}), 400
    username = payload.get("username", "")
    password = payload.get("password", "")
    valid_types = isinstance(username, str) and isinstance(password, str)
    credentials_ready = ADMIN_PASSWORD_HASH is not None
    valid = (
        valid_types
        and credentials_ready
        and len(username) <= 80
        and len(password) <= 256
        and constant_time_equal(username, ADMIN_USERNAME)
        and verify_admin_password(password)
    )
    if not valid:
        lock_seconds = _record_login_failure(client_key)
        if lock_seconds:
            return jsonify({"error": "Login failed. Too many attempts; access is temporarily locked."}), 429
        return jsonify({"error": "Username or password was not accepted."}), 401

    _record_login_success(client_key)
    session.clear()  # Rotate the session contents after successful authentication.
    session.permanent = True
    session["admin_authenticated"] = True
    session["csrf_token"] = secrets.token_urlsafe(32)
    return jsonify({"authenticated": True, "csrf_token": session["csrf_token"]})


@app.post("/api/admin/logout")
def admin_logout():
    if not invite_is_valid():
        return jsonify({"error": "A valid invitation code is required."}), 401
    if not request_has_csrf():
        return jsonify({"error": "Security token is missing or expired."}), 403
    session.clear()
    return jsonify({"authenticated": False})


@app.get("/api/status")
def status():
    if not invite_is_valid():
        return jsonify({"enabled": False, "message": "Enter a valid invitation code."}), 401
    if not INVITE_CODES:
        return jsonify({"enabled": False, "message": "No invitation code is configured. Restart using the Windows launcher."}), 503
    if ADMIN_PASSWORD_HASH is None:
        return jsonify({
            "enabled": False,
            "message": f"The admin password must contain at least {ADMIN_PASSWORD_MIN_LENGTH} characters. Restart using the Windows launcher.",
        }), 503
    if not AGENT_ENABLED:
        return jsonify({"enabled": False, "message": "Browser automation is disabled in the server configuration."})
    try:
        import browser_agent
        import ollama
        model_list = ollama.list()
        model_items = model_list.get("models", []) if isinstance(model_list, dict) else getattr(model_list, "models", [])
        available_models = set()
        for item in model_items:
            model_name = item.get("model", item.get("name", "")) if isinstance(item, dict) else getattr(item, "model", getattr(item, "name", ""))
            if model_name:
                available_models.add(str(model_name))
        configured_model = browser_agent.MODEL
        model_ready = any(name == configured_model or name.startswith(configured_model + ":") for name in available_models)
        if not model_ready:
            return jsonify({
                "enabled": False,
                "message": f"Ollama is running, but model '{configured_model}' is not installed. Use the Windows launcher to install it.",
            })
    except Exception as exc:
        app.logger.info("Agent readiness check failed: %s", type(exc).__name__)
        return jsonify({
            "enabled": False,
            "message": "Agent is not ready. Check that Ollama is running and the Python dependencies are installed.",
        }), 503
    return jsonify({
        "enabled": True,
        "message": f"Browser agent connected. Ollama model '{configured_model}' is ready.",
        "automation_browser": getattr(browser_agent, "BROWSER_CHOICE", "auto"),
    })


@app.get("/api/websites")
def websites():
    if not invite_is_valid():
        return jsonify({"error": "A valid invitation code is required."}), 401
    try:
        import browser_agent
        items = [{"name": name.title(), "url": url} for name, url in browser_agent.WEBSITES.items()]
    except Exception:
        app.logger.exception("Could not load approved websites")
        return jsonify({"error": "Could not load the approved website list."}), 503
    return jsonify({"websites": items})


@app.post("/api/tasks")
def create_task():
    global ACTIVE_TASK_ID
    if not invite_is_valid():
        return jsonify({"error": "A valid invitation code is required."}), 401
    if not admin_is_valid():
        return jsonify({"error": "Admin sign-in is required before starting a browser task."}), 401
    if not request_has_csrf():
        return jsonify({"error": "Security token is missing or expired. Refresh the dashboard and sign in again."}), 403
    if not AGENT_ENABLED:
        return jsonify({"error": "Browser automation is disabled."}), 503

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "A task request must be a JSON object."}), 400
    prompt = payload.get("prompt", "")
    if not isinstance(prompt, str) or not prompt.strip() or len(prompt.strip()) > 1000:
        return jsonify({"error": "Enter a task between 1 and 1,000 characters."}), 400

    with ACTIVE_LOCK:
        if ACTIVE_TASK_ID is not None:
            return jsonify({"error": "Another browser task is already running. Wait for it to finish."}), 409
        task_id = uuid.uuid4().hex
        ACTIVE_TASK_ID = task_id

    with TASKS_LOCK:
        TASKS[task_id] = {
            "id": task_id,
            "status": "running",
            "message": "Task queued.",
            "created_at": time.time(),
        }

    thread = threading.Thread(target=run_browser_task, args=(task_id, prompt.strip()), daemon=True)
    try:
        thread.start()
    except RuntimeError:
        with TASKS_LOCK:
            TASKS[task_id].update(status="failed", message="The task worker could not be started.")
        with ACTIVE_LOCK:
            ACTIVE_TASK_ID = None
        return jsonify({"error": "The task worker could not be started."}), 503
    return jsonify({"id": task_id, "status": "running"}), 202


@app.get("/api/tasks/<task_id>")
def get_task(task_id):
    if not invite_is_valid():
        return jsonify({"error": "A valid invitation code is required."}), 401
    with TASKS_LOCK:
        task = TASKS.get(task_id)
        if task is None:
            return jsonify({"error": "Task not found. It may have expired when the local server restarted."}), 404
        public = {key: value for key, value in task.items() if key != "created_at"}
        return jsonify(public)


@app.delete("/api/private-data")
def clear_private_data():
    if not invite_is_valid():
        return jsonify({"error": "A valid invitation code is required."}), 401
    if not admin_is_valid():
        return jsonify({"error": "Admin sign-in is required."}), 401
    if not request_has_csrf():
        return jsonify({"error": "Security token is missing or expired."}), 403
    # Hold the task lock for the entire cleanup so a new task cannot start
    # between the idle check and deletion of its working data.
    with ACTIVE_LOCK:
        if ACTIVE_TASK_ID is not None:
            return jsonify({"error": "Wait for the active browser task to finish before clearing private data."}), 409
        try:
            import browser_agent
            summary = browser_agent.clear_private_data()
        except Exception:
            app.logger.exception("Private data cleanup failed")
            return jsonify({"error": "Private data could not be completely cleared. Check the local server log."}), 500
    return jsonify({"cleared": True, "details": summary})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    if not INVITE_CODES:
        app.logger.error("No invitation code configured. Start BrowserAI with Foraibackendtasker.bat.")
    if ADMIN_PASSWORD_HASH is None:
        app.logger.error(
            "Admin password is missing or too short. Configure at least %d characters in the Windows launcher.",
            ADMIN_PASSWORD_MIN_LENGTH,
        )
    # Loopback only: do not expose the local browser or its data to a network.
    app.run(host="127.0.0.1", port=port, debug=False, threaded=True)
