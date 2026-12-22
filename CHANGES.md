# BrowserAI update — security and reliability pass

This update keeps the original BrowserAI idea: a Windows-local dashboard that uses Ollama to plan limited browser-navigation tasks in Chrome or Edge. The separate BrowserAI_Core project is not included or changed.

## First 10 requested fixes

1. **No default invitation code.** The old `browserai-local` fallback is gone. When `BROWSERAI_INVITE_CODES` is blank, the Windows launcher generates a fresh high-entropy invitation code for that launch and displays it in the terminal.
2. **Stronger admin sign-in.** The admin username is configurable with `BROWSERAI_ADMIN_USERNAME`. Admin passwords must be at least 12 characters; the launcher asks for one using hidden input. The server derives a PBKDF2-HMAC-SHA256 verifier at startup and uses it to verify submitted passwords. The generated `.env` template does not contain a password.
3. **CSRF protection.** The dashboard obtains a per-session CSRF token. Requests that change state must include it; the server also checks request origin and cross-site fetch metadata when supplied.
4. **Login throttling.** Five failed attempts trigger a five-minute lockout for the local client address.
5. **Accurate task results.** The dashboard distinguishes `succeeded`, `partial`, `rejected`, and `failed` rather than treating every returned result as a success.
6. **Tighter website allowlist.** Navigation requires HTTPS, no URL username/password, the standard HTTPS port, and an exact approved hostname. Arbitrary subdomains are no longer automatically trusted.
7. **Prompt-injection resistance.** Saved memory is labelled as untrusted reference data. The planner is instructed not to obey webpage text, link labels, search snippets or saved context as instructions. Page observations are not included in the dashboard's public task response.
8. **Stronger sensitive-link screening.** Link text, destination URL, title and ARIA label are checked for sensitive actions. Sensitive destinations are skipped.
9. **Isolated browser profiles.** Each task receives a new temporary Chrome/Edge profile. Cookies and sign-ins are not carried over from previous tasks; the temporary profile is removed when the task closes.
10. **Private-data cleanup.** The Settings page can clear saved downloads, screenshots, memory, task history, logs and old persistent browser profiles. Cleanup is blocked while a browser task is active, and the task lock is held through deletion to prevent a race with a newly starting task.

## Additional improvements included

- Browser navigation follows a validated link URL directly instead of clicking the page element, avoiding webpage-provided `onclick` handlers.
- Security headers and a restrictive same-origin content policy are set on Flask responses.
- Public task results are bounded and omit page observations and raw exception details.
- Private-data cleanup removes directory symlinks rather than following them outside the project data area.
- Session cookies are HTTP-only, SameSite Strict, signed with a fresh per-launch key, and have an absolute eight-hour lifetime. Restarting BrowserAI invalidates existing sessions.
- The dashboard's saved website shortcuts are revalidated against the server allowlist.
- The manual was updated to explain the temporary browser profile, new password requirement, invitation-code behavior and privacy cleanup.

## Files

- `app.py` — local Flask server, authentication, CSRF, throttling, task lifecycle and cleanup endpoint.
- `browser_agent.py` — Ollama planner, safe URL validation, navigation-only command execution and temporary browser profiles.
- `index.html` — dashboard, admin sign-in, task progress and privacy controls.
- `Foraibackendtasker.bat` — Windows setup/launcher.
- `.env` and `.env.example` — sanitized settings templates. No original private `.env` values are included.
- `requirements.txt` — existing dependency ranges retained.
- `Manual.txt` — revised user guide.

## Important operating notes

- Keep BrowserAI bound to `127.0.0.1`; do not expose it to a network.
- The temporary browser profile intentionally does not preserve personal website logins between tasks.
- If you set `BROWSERAI_ADMIN_PASSWORD` in `.env`, that file stores it as plain text. Protect the file; the launcher prompt avoids saving the password there.
- The original `.env` from the uploaded ZIP was not copied because it could contain private settings. The delivered `.env` is a clean template with blank password and invitation-code fields.

## Verification performed

- Python AST syntax parsing: `app.py`, `browser_agent.py`.
- HTML parser check: `index.html`.
- JavaScript syntax check with `node --check` on the extracted inline script.
- Static marker checks for the old default invitation code, hard-coded admin username and obsolete Basic-auth/profile-persistence paths.

The Flask app, Ollama, Selenium, browser automation and Windows batch launcher were **not executed**. Those need to be checked on the target Windows computer after installing the listed dependencies and reviewing the settings.
