"""BrowserAI local dashboard server.

This version uses a bounded task queue, an explicit plan-review gate, cancellable
workers, short-lived admin sessions and loopback-only HTTP. It intentionally
supports approved-site navigation and reading, not account or transaction actions.
"""
from __future__ import annotations

import atexit
import hashlib
import hmac
import json
import logging
import os
import queue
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

APP_VERSION = "2.2.0"
ADMIN_PASSWORD_MIN_LENGTH = 12
ADMIN_PASSWORD_ITERATIONS = 310_000
MAX_LOGIN_ATTEMPTS = 5
LOGIN_LOCKOUT_SECONDS = 300
MAX_TASK_RECORDS = 100
TASK_TTL_SECONDS = 6 * 60 * 60

def bounded_env_int(name: str, default: int, minimum: int, maximum: int) -> int:
    """Read a bounded integer setting without crashing on malformed local config."""
    try:
        value = int(os.environ.get(name, str(default)).strip())
    except (TypeError, ValueError):
        logging.getLogger("BrowserAI.Server").warning("Invalid integer setting %s; using default %d", name, default)
        value = default
    return max(minimum, min(value, maximum))

MAX_TASK_RUNTIME_SECONDS = bounded_env_int("BROWSERAI_TASK_TIMEOUT", 300, 60, 900)
MAX_QUEUE_SIZE = bounded_env_int("BROWSERAI_QUEUE_LIMIT", 5, 1, 20)

INVITE_CODES = tuple(
    value.strip()
    for value in os.environ.get("BROWSERAI_INVITE_CODES", "").split(",")
    if value.strip()
)
ADMIN_USERNAME = os.environ.get("BROWSERAI_ADMIN_USERNAME", "admin").strip() or "admin"
ADMIN_PASSWORD = os.environ.get("BROWSERAI_ADMIN_PASSWORD", "")
ADMIN_PASSWORD_SALT = secrets.token_bytes(16)
ADMIN_PASSWORD_HASH = (
    hashlib.pbkdf2_hmac(
        "sha256", ADMIN_PASSWORD.encode("utf-8"),
        ADMIN_PASSWORD_SALT, ADMIN_PASSWORD_ITERATIONS
    )
    if len(ADMIN_PASSWORD) >= ADMIN_PASSWORD_MIN_LENGTH
    else None
)
AGENT_ENABLED = os.environ.get("BROWSERAI_AGENT_ENABLED", "true").strip().lower() == "true"

app = Flask(__name__)
app.secret_key = secrets.token_bytes(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    SESSION_COOKIE_SECURE=False,  # Local HTTP is bound to loopback only.
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    SESSION_REFRESH_EACH_REQUEST=False,
    MAX_CONTENT_LENGTH=16 * 1024,
)

logger = logging.getLogger("BrowserAI.Server")
logger.setLevel(getattr(logging, os.environ.get("BROWSERAI_LOG_LEVEL", "INFO").upper(), logging.INFO))
logger.propagate = False
if not logger.handlers:
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
    logger.addHandler(handler)

TASKS_LOCK = threading.RLock()
LOGIN_LOCK = threading.Lock()
LOGIN_ATTEMPTS: dict[str, dict[str, float | int]] = {}
SETTINGS_LOCK = threading.Lock()


def constant_time_equal(left: str, right: str) -> bool:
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
    return request.headers.get("Sec-Fetch-Site", "").lower() != "cross-site"


def admin_is_valid() -> bool:
    return session.get("admin_authenticated") is True


def require_invite():
    if not invite_is_valid():
        return jsonify({"error": "A valid invitation code is required."}), 401
    return None


def require_admin():
    if not admin_is_valid():
        return jsonify({"error": "Admin sign-in is required for this action."}), 401
    if not request_has_csrf():
        return jsonify({"error": "The security token is missing or expired. Refresh the dashboard and sign in again."}), 403
    return None


def verify_admin_password(candidate: str) -> bool:
    if not isinstance(candidate, str) or ADMIN_PASSWORD_HASH is None:
        return False
    candidate_hash = hashlib.pbkdf2_hmac(
        "sha256", candidate.encode("utf-8"),
        ADMIN_PASSWORD_SALT, ADMIN_PASSWORD_ITERATIONS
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
    if raw == "SUCCESS" and result.get("verified") is not True:
        return ("partial", "The steps ran, but the final browser state could not be verified. Review the result.")
    mapping = {
        "SUCCESS": ("succeeded", "Task completed successfully."),
        "PARTIAL": ("partial", "Task partly completed. Review the result."),
        "REJECTED": ("rejected", "The proposed plan was rejected by a safety or validation check."),
        "FAILED": ("failed", "The task did not complete."),
        "CANCELLED": ("cancelled", "Task cancelled."),
        "TIMED_OUT": ("timed_out", "Task reached its time limit and stopped."),
    }
    return mapping.get(raw, ("failed", "The agent did not return a recognized result."))


def _public_result(result: dict) -> dict:
    public = {}
    for key in (
        "status", "total", "completed", "failed", "rejected",
        "recovery_attempts", "verified", "summary"
    ):
        value = result.get(key)
        if isinstance(value, (str, int, float, bool)) or value is None:
            public[key] = value
    commands = result.get("commands", [])
    if isinstance(commands, list):
        public["commands"] = [str(item)[:500] for item in commands[:35]]
    errors = result.get("errors", [])
    if isinstance(errors, list):
        public["errors"] = [
            {"type": str(item.get("type", "ERROR"))[:40], "error": str(item.get("error", "Step did not complete."))[:180]}
            for item in errors[:20] if isinstance(item, dict)
        ]
    return public


def _safe_error(exc: Exception) -> str:
    name = type(exc).__name__
    mapping = {
        "TaskCancelled": "The task was cancelled.",
        "TaskTimedOut": "The task reached its time limit.",
        "TimeoutError": "A connected service took too long to respond.",
        "ConnectionError": "Could not connect to the local AI service. Check that Ollama is running.",
        "WebDriverException": "The browser stopped responding. Close other browser windows and try again.",
        "ValueError": "The request or generated plan did not pass validation.",
    }
    return mapping.get(name, "The task could not be completed. Check the local diagnostic log.")


class TaskManager:
    """One bounded worker queue with user approval between planning and execution."""

    TERMINAL = {"succeeded", "partial", "rejected", "failed", "cancelled", "timed_out"}

    def __init__(self):
        self.tasks: dict[str, dict] = {}
        self.cancel_events: dict[str, threading.Event] = {}
        self.queue: queue.Queue[tuple[str, str]] = queue.Queue(maxsize=MAX_QUEUE_SIZE)
        self.lock = threading.RLock()
        self.active_lock = threading.Lock()
        self.active_id: str | None = None
        self.active_driver = None
        self.worker: threading.Thread | None = None
        self.shutdown_event = threading.Event()

    def _prune(self):
        now = time.time()
        with self.lock:
            for task_id, task in list(self.tasks.items()):
                if task.get("status") in self.TERMINAL and now - float(task.get("updated_at", now)) > TASK_TTL_SECONDS:
                    self.tasks.pop(task_id, None)
                    self.cancel_events.pop(task_id, None)
            if len(self.tasks) > MAX_TASK_RECORDS:
                terminal = sorted(
                    ((task_id, task) for task_id, task in self.tasks.items() if task.get("status") in self.TERMINAL),
                    key=lambda item: float(item[1].get("updated_at", 0))
                )
                for task_id, _ in terminal[:max(0, len(self.tasks) - MAX_TASK_RECORDS)]:
                    self.tasks.pop(task_id, None)
                    self.cancel_events.pop(task_id, None)

    def _update(self, task_id: str, **changes):
        with self.lock:
            task = self.tasks.get(task_id)
            if not task:
                return
            task.update(changes)
            task["updated_at"] = time.time()

    def public(self, task: dict) -> dict:
        fields = (
            "id", "status", "stage", "message", "progress",
            "created_at", "updated_at", "plan", "result", "error"
        )
        return {key: task[key] for key in fields if key in task}

    def start(self):
        with self.lock:
            if self.worker and self.worker.is_alive():
                return
            self.shutdown_event.clear()
            self.worker = threading.Thread(target=self._worker_loop, name="BrowserAI-TaskWorker", daemon=True)
            self.worker.start()

    def submit(self, prompt: str):
        self._prune()
        task_id = uuid.uuid4().hex
        event = threading.Event()
        now = time.time()
        task = {
            "id": task_id,
            "status": "queued",
            "stage": "queued",
            "message": "Waiting in the task queue.",
            "progress": {"completed": 0, "total": 0, "current": ""},
            "created_at": now,
            "updated_at": now,
            "_prompt": prompt,
            "_plan": None,
        }
        with self.lock:
            if self.shutdown_event.is_set():
                raise RuntimeError("The local task worker is shutting down.")
            pending = sum(
                item.get("status") in {"queued", "planning", "awaiting_approval", "running", "cancelling"}
                for item in self.tasks.values()
            )
            if pending >= MAX_QUEUE_SIZE + 1:
                raise OverflowError("BrowserAI is at its task limit, including plans awaiting approval. Finish or cancel an existing task first.")
            self.tasks[task_id] = task
            self.cancel_events[task_id] = event
            try:
                self.queue.put_nowait((task_id, "plan"))
            except queue.Full:
                self.tasks.pop(task_id, None)
                self.cancel_events.pop(task_id, None)
                raise OverflowError("The task queue is full. Wait for a slot and try again.")
        self.start()
        return task_id

    def approve(self, task_id: str) -> bool:
        with self.lock:
            task = self.tasks.get(task_id)
            if not task or task.get("status") != "awaiting_approval":
                return False
            if self.queue.full():
                return False
            task["status"] = "queued"
            task["stage"] = "approved"
            task["message"] = "Plan approved. Waiting for an execution slot."
            task["updated_at"] = time.time()
            self.queue.put_nowait((task_id, "execute"))
        self.start()
        return True

    def cancel(self, task_id: str) -> tuple[bool, str]:
        driver = None
        with self.lock:
            task = self.tasks.get(task_id)
            if not task:
                return False, "Task not found."
            if task.get("status") in self.TERMINAL:
                return False, "This task has already finished."
            event = self.cancel_events.get(task_id)
            if event:
                event.set()
            if task.get("status") in {"queued", "awaiting_approval"}:
                task.update(status="cancelled", stage="cancelled", message="Task cancelled before execution.")
                task["updated_at"] = time.time()
                return True, "Task cancelled."
            task.update(status="cancelling", message="Cancellation requested. Closing the active browser task safely.")
            task["updated_at"] = time.time()
            if self.active_id == task_id:
                driver = self.active_driver
        # Quitting a WebDriver breaks a currently blocking browser call; the worker
        # owns final profile deletion and will close it again idempotently.
        if driver is not None:
            try:
                driver.quit()
            except Exception:
                logger.info("Browser was already closed during cancellation")
        return True, "Cancellation requested."

    def _worker_loop(self):
        while not self.shutdown_event.is_set():
            try:
                task_id, phase = self.queue.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self._process(task_id, phase)
            finally:
                self.queue.task_done()

    def _process(self, task_id: str, phase: str):
        with self.lock:
            task = self.tasks.get(task_id)
            event = self.cancel_events.get(task_id)
            if not task or event is None or task.get("status") in self.TERMINAL:
                return
        if event.is_set():
            self._update(task_id, status="cancelled", stage="cancelled", message="Task cancelled.")
            return

        with self.active_lock:
            self.active_id = task_id
            self.active_driver = None

        driver = None
        try:
            import browser_agent as agent
            _load_runtime_settings(agent)
            deadline = time.monotonic() + MAX_TASK_RUNTIME_SECONDS
            prompt = task["_prompt"]

            if phase == "plan":
                self._update(
                    task_id, status="planning", stage="planning",
                    message="Creating a proposed plan. Nothing will happen in the browser until you approve it.",
                    progress={"completed": 0, "total": 0, "current": "Planning"}
                )
                plan = agent.generate_plan(
                    prompt,
                    memory_context=agent.get_memory_context(prompt),
                    cancel_event=event,
                    deadline=deadline,
                )
                if event.is_set():
                    raise agent.TaskCancelled()
                clean_plan = {
                    "summary": str(plan.get("summary", ""))[:500],
                    "commands": [str(command)[:500] for command in plan.get("commands", [])],
                }
                self._update(
                    task_id, status="awaiting_approval", stage="awaiting_approval",
                    message="Review the proposed steps below. Browser actions are paused until you approve.",
                    progress={"completed": 0, "total": len(clean_plan["commands"]), "current": "Waiting for approval"},
                    plan=clean_plan,
                )
                with self.lock:
                    current = self.tasks.get(task_id)
                    if current:
                        current["_plan"] = clean_plan
                return

            with self.lock:
                plan = task.get("_plan")
            if not isinstance(plan, dict) or not agent.validate_ai_plan(plan):
                raise ValueError("The saved plan did not pass validation.")

            self._update(
                task_id, status="running", stage="starting_browser",
                message="Starting an isolated browser session.",
                progress={"completed": 0, "total": len(plan["commands"]), "current": "Starting browser"}
            )
            driver = agent.start_browser(cancel_event=event)
            with self.active_lock:
                if self.active_id == task_id:
                    self.active_driver = driver

            def on_progress(info: dict):
                bounded = {
                    "completed": int(info.get("completed", 0)),
                    "total": int(info.get("total", 0)),
                    "current": str(info.get("current", ""))[:180],
                }
                stage = str(info.get("stage", "running"))[:40]
                self._update(
                    task_id,
                    status="running",
                    stage=stage,
                    message=f"Step {bounded['completed']} of {bounded['total']}: {bounded['current'] or 'Working'}",
                    progress=bounded,
                )

            driver, result = agent.run_task(
                prompt,
                driver,
                approved_plan=plan,
                cancel_event=event,
                deadline=deadline,
                progress_callback=on_progress,
            )
            if event.is_set() and result.get("status") not in {"CANCELLED", "TIMED_OUT"}:
                result["status"] = "CANCELLED"

            status, message = _public_task_status(result)
            public_result = _public_result(result)
            self._update(
                task_id,
                status=status,
                stage=status,
                message=message,
                result=public_result,
                progress={
                    "completed": int(result.get("completed", 0)),
                    "total": int(result.get("total", len(plan["commands"]))),
                    "current": "Finished",
                },
            )
        except Exception as exc:
            status_name = type(exc).__name__
            if status_name == "TaskCancelled" or event.is_set():
                status, message = "cancelled", "Task cancelled."
            elif status_name == "TaskTimedOut":
                status, message = "timed_out", "Task reached its time limit and stopped."
            else:
                status, message = "failed", _safe_error(exc)
                logger.warning("Task %s failed (%s)", task_id, status_name)
            self._update(task_id, status=status, stage=status, message=message, error=message)
        finally:
            if driver is not None:
                try:
                    agent.close_browser(driver)
                except Exception:
                    logger.warning("Browser cleanup did not finish normally")
            with self.active_lock:
                if self.active_id == task_id:
                    self.active_id = None
                    self.active_driver = None
            self._prune()

    def has_pending(self) -> bool:
        with self.lock:
            if self.queue.unfinished_tasks:
                return True
            return any(
                task.get("status") in {"queued", "planning", "awaiting_approval", "running", "cancelling"}
                for task in self.tasks.values()
            )

    def clear_history(self):
        with self.lock:
            for event in self.cancel_events.values():
                event.set()
            self.tasks.clear()
            self.cancel_events.clear()

    def list_tasks(self, limit: int = 50):
        self._prune()
        with self.lock:
            items = sorted(self.tasks.values(), key=lambda item: item.get("created_at", 0), reverse=True)
            return [self.public(item) for item in items[:max(1, min(limit, 50))]]

    def get(self, task_id: str):
        self._prune()
        with self.lock:
            task = self.tasks.get(task_id)
            return self.public(task) if task else None

    def shutdown(self):
        self.shutdown_event.set()
        with self.lock:
            for event in self.cancel_events.values():
                event.set()
            for task in self.tasks.values():
                if task.get("status") in {"queued", "awaiting_approval", "planning", "running", "cancelling"}:
                    task.update(status="cancelled", stage="cancelled", message="Local server is shutting down.")
                    task["updated_at"] = time.time()
        with self.active_lock:
            driver = self.active_driver
        if driver is not None:
            try:
                driver.quit()
            except Exception:
                pass


TASK_MANAGER = TaskManager()
atexit.register(TASK_MANAGER.shutdown)


def _settings_path():
    import browser_agent
    return browser_agent.DATA_DIR / "settings.json"


def _load_runtime_settings(agent):
    path = _settings_path()
    if path.is_symlink():
        logger.warning("Ignoring symlinked runtime settings file")
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    except (OSError, json.JSONDecodeError):
        data = {}
    if not isinstance(data, dict):
        return
    browser = data.get("browser")
    model = data.get("model")
    headless = data.get("headless")
    if browser in {"auto", "chrome", "edge"}:
        agent.BROWSER_CHOICE = browser
    if isinstance(model, str) and 1 <= len(model) <= 100:
        agent.MODEL = model
        agent.OLLAMA_CLIENT = agent.ollama.Client(timeout=agent.OLLAMA_TIMEOUT_SECONDS)
    if isinstance(headless, bool):
        agent.HEADLESS = headless


def _save_runtime_settings(values: dict):
    path = _settings_path()
    if path.is_symlink():
        raise OSError("Runtime settings file must not be a symbolic link")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(values, indent=2), encoding="utf-8")
    os.replace(temporary, path)


def _available_models(agent) -> list[str]:
    try:
        response = agent.ollama.Client(timeout=5).list()
        models = response.get("models", []) if isinstance(response, dict) else getattr(response, "models", [])
        names = []
        for item in models:
            value = item.get("model", item.get("name", "")) if isinstance(item, dict) else getattr(item, "model", getattr(item, "name", ""))
            if value:
                names.append(str(value))
        return sorted(set(names))
    except Exception:
        return []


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
    return jsonify({"ok": True, "mode": "local", "version": APP_VERSION})


@app.get("/api/version")
def version():
    if not invite_is_valid():
        return jsonify({"error": "A valid invitation code is required."}), 401
    return jsonify({"app": APP_VERSION, "agent": "2.2.0"})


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
    username, password = payload.get("username", ""), payload.get("password", "")
    valid = (
        isinstance(username, str) and isinstance(password, str)
        and len(username) <= 80 and len(password) <= 256
        and constant_time_equal(username, ADMIN_USERNAME)
        and verify_admin_password(password)
    )
    if not valid:
        lock_seconds = _record_login_failure(client_key)
        if lock_seconds:
            return jsonify({"error": "Login failed. Too many attempts; access is temporarily locked."}), 429
        return jsonify({"error": "Username or password was not accepted."}), 401
    _record_login_success(client_key)
    session.clear()
    session.permanent = True
    session["admin_authenticated"] = True
    session["csrf_token"] = secrets.token_urlsafe(32)
    return jsonify({"authenticated": True, "csrf_token": session["csrf_token"]})


@app.post("/api/admin/logout")
def admin_logout():
    invite_error = require_invite()
    if invite_error:
        return invite_error
    if not request_has_csrf():
        return jsonify({"error": "Security token is missing or expired."}), 403
    session.clear()
    return jsonify({"authenticated": False})


@app.get("/api/status")
def status():
    if require_invite():
        return require_invite()
    if not INVITE_CODES:
        return jsonify({"enabled": False, "message": "No invitation code is configured. Start with the Windows launcher."}), 503
    if ADMIN_PASSWORD_HASH is None:
        return jsonify({"enabled": False, "message": "Set an admin password of at least 12 characters in the launcher setup."}), 503
    if not AGENT_ENABLED:
        return jsonify({"enabled": False, "message": "Browser automation is disabled in local settings."})
    try:
        import browser_agent
        _load_runtime_settings(browser_agent)
        models = _available_models(browser_agent)
        configured = browser_agent.MODEL
        model_ready = any(name == configured or name.startswith(configured + ":") for name in models)
        if not model_ready:
            return jsonify({
                "enabled": False,
                "message": f"Ollama is running, but model '{configured}' is not installed.",
                "model": configured,
                "available_models": models,
            })
        return jsonify({
            "enabled": True,
            "message": f"Browser agent ready. Model '{configured}' is available.",
            "model": configured,
            "available_models": models,
            "automation_browser": browser_agent.BROWSER_CHOICE,
            "queue_limit": MAX_QUEUE_SIZE,
        })
    except Exception as exc:
        logger.info("Agent readiness check failed (%s)", type(exc).__name__)
        return jsonify({"enabled": False, "message": "Agent is not ready. Check the local Ollama service and installed packages."}), 503


@app.get("/api/settings")
def get_settings():
    if require_invite():
        return require_invite()
    if not admin_is_valid():
        return jsonify({"error": "Admin sign-in is required."}), 401
    try:
        import browser_agent
        _load_runtime_settings(browser_agent)
        return jsonify({
            "model": browser_agent.MODEL,
            "browser": browser_agent.BROWSER_CHOICE,
            "headless": bool(browser_agent.HEADLESS),
            "available_models": _available_models(browser_agent),
            "task_timeout_seconds": MAX_TASK_RUNTIME_SECONDS,
            "queue_limit": MAX_QUEUE_SIZE,
        })
    except Exception:
        return jsonify({"error": "Settings could not be loaded."}), 503


@app.put("/api/settings")
def update_settings():
    if require_invite():
        return require_invite()
    denied = require_admin()
    if denied:
        return denied
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Settings must be a JSON object."}), 400
    try:
        import browser_agent
        _load_runtime_settings(browser_agent)
        browser = payload.get("browser", browser_agent.BROWSER_CHOICE)
        model = payload.get("model", browser_agent.MODEL)
        headless = payload.get("headless", browser_agent.HEADLESS)
        if browser not in {"auto", "chrome", "edge"}:
            return jsonify({"error": "Browser must be auto, chrome or edge."}), 400
        if not isinstance(model, str) or not re_full_model(model):
            return jsonify({"error": "Enter a valid installed Ollama model name."}), 400
        if not isinstance(headless, bool):
            return jsonify({"error": "Headless must be a true/false value."}), 400
        models = _available_models(browser_agent)
        if not any(item == model or item.startswith(model + ":") for item in models):
            return jsonify({"error": "That model is not installed in Ollama yet."}), 400
        if TASK_MANAGER.has_pending():
            return jsonify({"error": "Wait until queued, awaiting-approval and active tasks finish before changing settings."}), 409
        values = {"browser": browser, "model": model, "headless": headless}
        with SETTINGS_LOCK:
            _save_runtime_settings(values)
            browser_agent.BROWSER_CHOICE = browser
            browser_agent.MODEL = model
            browser_agent.HEADLESS = headless
            browser_agent.OLLAMA_CLIENT = browser_agent.ollama.Client(timeout=browser_agent.OLLAMA_TIMEOUT_SECONDS)
        return jsonify({"saved": True, **values})
    except Exception as exc:
        logger.warning("Settings save failed (%s)", type(exc).__name__)
        return jsonify({"error": "Settings could not be saved. Check local folder permissions."}), 500


def re_full_model(value: str) -> bool:
    import re
    return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}", value))


@app.get("/api/websites")
def websites():
    if require_invite():
        return require_invite()
    try:
        import browser_agent
        items = [{"name": name.title(), "url": url} for name, url in browser_agent.WEBSITES.items()]
        return jsonify({"websites": items})
    except Exception:
        logger.exception("Could not load approved websites")
        return jsonify({"error": "Could not load the approved website list."}), 503


@app.post("/api/tasks")
def create_task():
    if require_invite():
        return require_invite()
    denied = require_admin()
    if denied:
        return denied
    if not AGENT_ENABLED:
        return jsonify({"error": "Browser automation is disabled."}), 503
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "A task request must be a JSON object."}), 400
    prompt = payload.get("prompt", "")
    if not isinstance(prompt, str) or not prompt.strip() or len(prompt.strip()) > 1000:
        return jsonify({"error": "Enter a task between 1 and 1,000 characters."}), 400
    try:
        task_id = TASK_MANAGER.submit(prompt.strip())
    except OverflowError as exc:
        return jsonify({"error": str(exc)}), 429
    except RuntimeError:
        return jsonify({"error": "The task worker is shutting down. Restart BrowserAI."}), 503
    return jsonify({"id": task_id, "status": "queued", "message": "Your task is queued for planning."}), 202


@app.get("/api/tasks")
def list_tasks():
    if require_invite():
        return require_invite()
    if not admin_is_valid():
        return jsonify({"error": "Admin sign-in is required."}), 401
    return jsonify({"tasks": TASK_MANAGER.list_tasks(50)})


@app.get("/api/tasks/<task_id>")
def get_task(task_id):
    if require_invite():
        return require_invite()
    if not admin_is_valid():
        return jsonify({"error": "Admin sign-in is required."}), 401
    task = TASK_MANAGER.get(task_id)
    if task is None:
        return jsonify({"error": "Task not found. It may have expired or the server may have restarted."}), 404
    return jsonify(task)


@app.post("/api/tasks/<task_id>/approve")
def approve_task(task_id):
    if require_invite():
        return require_invite()
    denied = require_admin()
    if denied:
        return denied
    if not TASK_MANAGER.approve(task_id):
        return jsonify({"error": "This plan is no longer awaiting approval, or the task queue is full."}), 409
    return jsonify({"approved": True, "status": "queued"})


@app.post("/api/tasks/<task_id>/cancel")
def cancel_task(task_id):
    if require_invite():
        return require_invite()
    denied = require_admin()
    if denied:
        return denied
    success, message = TASK_MANAGER.cancel(task_id)
    if not success:
        return jsonify({"error": message}), 409
    return jsonify({"cancelled": True, "message": message})


@app.get("/api/history")
def task_history():
    if require_invite():
        return require_invite()
    if not admin_is_valid():
        return jsonify({"error": "Admin sign-in is required."}), 401
    try:
        import browser_agent
        return jsonify({"tasks": browser_agent.get_task_history(50)})
    except Exception:
        return jsonify({"error": "Task history could not be loaded."}), 503


@app.get("/api/memory")
def get_memory():
    if require_invite():
        return require_invite()
    if not admin_is_valid():
        return jsonify({"error": "Admin sign-in is required."}), 401
    try:
        import browser_agent
        facts = browser_agent.get_memory()
        return jsonify({"facts": facts[:100]})
    except Exception:
        return jsonify({"error": "Saved memory could not be loaded."}), 503


@app.delete("/api/memory")
def clear_memory():
    if require_invite():
        return require_invite()
    denied = require_admin()
    if denied:
        return denied
    try:
        import browser_agent
        cleared = browser_agent.clear_memory()
        return jsonify({"cleared": bool(cleared)})
    except Exception:
        return jsonify({"error": "Saved memory could not be cleared."}), 500


@app.delete("/api/memory/<int:index>")
def delete_memory_fact(index: int):
    if require_invite():
        return require_invite()
    denied = require_admin()
    if denied:
        return denied
    try:
        import browser_agent
        facts = browser_agent.get_memory()
        if index < 0 or index >= len(facts) or not browser_agent.remove_memory_fact(facts[index]):
            return jsonify({"error": "That memory item no longer exists."}), 404
        return jsonify({"deleted": True})
    except Exception:
        return jsonify({"error": "The memory item could not be deleted."}), 500


@app.get("/api/screenshots")
def list_screenshots():
    if require_invite():
        return require_invite()
    if not admin_is_valid():
        return jsonify({"error": "Admin sign-in is required."}), 401
    try:
        import browser_agent
        return jsonify({"screenshots": browser_agent.list_screenshots()})
    except Exception:
        return jsonify({"error": "Screenshots could not be listed."}), 503


@app.delete("/api/screenshots/<path:filename>")
def delete_screenshot(filename: str):
    if require_invite():
        return require_invite()
    denied = require_admin()
    if denied:
        return denied
    try:
        import browser_agent
        if not browser_agent.delete_screenshot(filename):
            return jsonify({"error": "That screenshot could not be found or deleted."}), 404
        return jsonify({"deleted": True})
    except Exception:
        return jsonify({"error": "The screenshot could not be deleted."}), 500


@app.get("/api/downloads")
def list_downloads():
    if require_invite():
        return require_invite()
    if not admin_is_valid():
        return jsonify({"error": "Admin sign-in is required."}), 401
    try:
        import browser_agent
        return jsonify({"downloads": browser_agent.get_downloaded_files()})
    except Exception:
        return jsonify({"error": "Downloads could not be listed."}), 503


@app.delete("/api/private-data")
def clear_private_data():
    if require_invite():
        return require_invite()
    denied = require_admin()
    if denied:
        return denied
    if TASK_MANAGER.has_pending():
        return jsonify({"error": "Wait for queued, awaiting-approval and active tasks to finish before clearing private data."}), 409
    try:
        import browser_agent
        summary = browser_agent.clear_private_data()
        TASK_MANAGER.clear_history()
    except Exception:
        logger.exception("Private data cleanup failed")
        return jsonify({"error": "Private data could not be completely cleared. Check the local server log."}), 500
    return jsonify({"cleared": True, "details": summary})


@app.get("/api/setup")
def setup_status():
    if require_invite():
        return require_invite()
    if not admin_is_valid():
        return jsonify({"error": "Admin sign-in is required."}), 401
    try:
        import browser_agent
        models = _available_models(browser_agent)
        return jsonify({
            "python_server": True,
            "ollama": bool(models),
            "configured_model": browser_agent.MODEL,
            "model_ready": any(name == browser_agent.MODEL or name.startswith(browser_agent.MODEL + ":") for name in models),
            "browser_preference": browser_agent.BROWSER_CHOICE,
            "browser_note": "Chrome or Edge is checked when a task starts.",
        })
    except Exception:
        return jsonify({"python_server": True, "ollama": False, "model_ready": False}), 503


if __name__ == "__main__":
    if not INVITE_CODES:
        logger.error("No invitation code configured. Start BrowserAI with the Windows launcher.")
    if ADMIN_PASSWORD_HASH is None:
        logger.error("Admin password must contain at least %d characters.", ADMIN_PASSWORD_MIN_LENGTH)
    port = bounded_env_int("PORT", 5000, 1024, 65535)
    try:
        app.run(host="127.0.0.1", port=port, debug=False, threaded=True)
    finally:
        TASK_MANAGER.shutdown()
