"""TrustVault WSGI application."""
import base64
import hmac
import logging
import os
import re
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone
from email.parser import BytesParser
from email.policy import default
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from urllib.parse import parse_qs, quote

import documents
import views
from storage import ROOT, SESSION_TTL, Store, digest, password_hash

LOGGER = logging.getLogger(__name__)
USERNAME = re.compile(r"[a-z0-9][a-z0-9_.-]{2,31}")
DOC_PATH = re.compile(r"/documents/([0-9a-f]{32})(?:/(download|audit|share|revoke|delete|view/([1-9][0-9]{0,2})))?")
DUMMY_SALT = "0" * 32


class Abort(Exception):
    def __init__(self, status, message):
        self.status = status
        self.message = message


def response(body="", status=200, headers=()):
    return status, body.encode("utf-8") if isinstance(body, str) else body, list(headers)


def redirect(location, extra=()):
    return response(status=303, headers=[("Location", location), *extra])


def form_data(env, upload=False):
    cap = documents.MAX_FILE + 65_536 if upload else 8192
    try:
        size = int(env.get("CONTENT_LENGTH") or 0)
    except ValueError:
        raise Abort(400, "Invalid request length.")
    if not 0 < size <= cap:
        raise Abort(413 if size > cap else 400, "Request size is outside the permitted range.")
    content_type = env.get("CONTENT_TYPE", "")
    data = env["wsgi.input"].read(size)
    if upload and content_type.lower().startswith("multipart/form-data;"):
        if "\r" in content_type or "\n" in content_type or len(content_type) > 512:
            raise Abort(400, "Invalid upload format.")
        message = BytesParser(policy=default).parsebytes(
            b"Content-Type: " + content_type.encode("latin-1") + b"\r\n\r\n" + data)
        if message.defects or not message.is_multipart():
            raise Abort(400, "Invalid upload format.")
        parts = list(message.iter_parts())
        if len(parts) != 2:
            raise Abort(400, "Expected a file and a form token.")
        fields = {}
        for part in parts:
            name = part.get_param("name", header="content-disposition")
            if (name not in {"csrf", "document"} or name in fields or part.is_multipart()
                    or part.get_content_disposition() != "form-data"
                    or part.get("Content-Transfer-Encoding") or part.defects):
                raise Abort(400, "Invalid upload field.")
            payload = part.get_payload(decode=True)
            if name == "csrf":
                fields[name] = payload.decode("ascii", errors="replace")
            else:
                fields[name] = (part.get_filename() or "", payload)
        return fields
    if not upload and content_type.split(";", 1)[0] == "application/x-www-form-urlencoded":
        try:
            fields = parse_qs(data.decode("utf-8"), keep_blank_values=True,
                              strict_parsing=True, max_num_fields=12, errors="strict")
        except (ValueError, UnicodeError):
            raise Abort(400, "Invalid form data.")
        if any(len(values) != 1 for values in fields.values()):
            raise Abort(400, "Duplicate form field.")
        return {name: values[0] for name, values in fields.items()}
    raise Abort(415, "Use the HTML form to send this request.")


def token_hash(env):
    cookie = SimpleCookie()
    try:
        cookie.load(env.get("HTTP_COOKIE", ""))
    except CookieError:
        return None
    item = cookie.get("tv_session")
    if item and re.fullmatch(r"[A-Za-z0-9_-]{43}", item.value):
        return digest(item.value)
    return None


class Application:
    def __init__(self, directory=None, production=False):
        self.store = Store(directory or os.getenv("TRUSTVAULT_DATA", ROOT / "data"), production)
        self.production = production

    def cookie(self, token="", age=SESSION_TTL):
        secure = "; Secure" if self.production else ""
        return ("Set-Cookie", f"tv_session={token}; Path=/; Max-Age={age}; HttpOnly; SameSite=Lax{secure}")

    def __call__(self, env, start_response):
        try:
            status, body, headers = self.dispatch(env)
        except Abort as error:
            status, body, headers = response(views.page("Request unavailable",
                f'<h1>{HTTPStatus(error.status).phrase}</h1><p>{views.e(error.message)}</p>'
                '<p><a href="/">Return to TrustVault</a></p>'), error.status)
        except Exception:
            LOGGER.exception("TrustVault request failed")
            status, body, headers = response(views.page("Error", '<h1>Something went wrong</h1>'
                                             '<p>Retry your request in a moment.</p>'), 500)
        if not any(name.lower() == "content-type" for name, _ in headers):
            headers.append(("Content-Type", "text/html; charset=utf-8"))
        headers.extend([
            ("Content-Length", str(len(body))),
            ("Cache-Control", "private, no-store, max-age=0"),
            ("Pragma", "no-cache"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src data:; "
             "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
        ])
        if self.production:
            headers.append(("Strict-Transport-Security", "max-age=31536000"))
        start_response(f"{status} {HTTPStatus(status).phrase}", headers)
        return [b"" if env["REQUEST_METHOD"] == "HEAD" else body]

    def dispatch(self, env):
        method, path = env["REQUEST_METHOD"], env["PATH_INFO"]
        if path == "/health" and method in {"GET", "HEAD"}:
            with self.store.connection() as db:
                db.execute("SELECT 1 FROM users LIMIT 1")
            return response("ok\n", headers=[("Content-Type", "text/plain; charset=utf-8")])
        if path == "/style.css" and method == "GET":
            return response((ROOT / "style.css").read_bytes(), headers=[("Content-Type", "text/css")])
        if method not in {"GET", "POST"}:
            raise Abort(405, "Method unavailable.")
        match = DOC_PATH.fullmatch(path)
        action = match[2] if match else None
        if match and ((method == "POST") != (action in {"share", "revoke", "delete"})):
            raise Abort(405, "Use the document controls to perform this action.")
        if not match and path not in {"/", "/login", "/signup", "/logout", "/upload"}:
            raise Abort(404, "This page is unavailable.")
        if (path == "/" and method != "GET") or (path in {"/logout", "/upload"} and method != "POST"):
            raise Abort(405, "Method unavailable.")

        form = form_data(env, path == "/upload") if method == "POST" else {}
        old = token_hash(env)
        auth_page = path in {"/login", "/signup"}
        audit_access = bool(action and (action == "download" or action.startswith("view/")))
        with self.store.transaction(write=method == "POST" or auth_page or audit_access) as db:
            session = db.execute("""SELECT s.csrf, s.user_id, u.username, u.is_admin
                FROM sessions s LEFT JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = ? AND s.expires > ?""", (old, int(time.time()))).fetchone()
            if method == "POST":
                csrf = form.get("csrf", "")
                if not session or not csrf.isascii() or not hmac.compare_digest(session["csrf"], csrf):
                    raise Abort(403, "The form expired. Reload the page and try again.")
            if auth_page:
                return self.authenticate(db, method, path[1:], session, old, form)
            if not session or session["user_id"] is None:
                if path == "/":
                    return redirect("/login")
                raise Abort(401, "Sign in to access your vault.")
            if path == "/logout":
                db.execute("DELETE FROM sessions WHERE token_hash = ?", (old,))
                return redirect("/login", [self.cookie(age=0)])
            if path == "/":
                return self.dashboard(db, session)
            if path == "/upload":
                return self.upload(db, session, *form["document"])
            return self.document(db, session, match[1], action, match[3], form)

    def authenticate(self, db, method, mode, session, old, form):
        if session and session["user_id"] is not None:
            return redirect("/")
        if method == "GET":
            if session:
                return response(views.auth(mode, session["csrf"]))
            token = self.store.new_session(db)
            csrf = db.execute("SELECT csrf FROM sessions WHERE token_hash = ?",
                              (digest(token),)).fetchone()["csrf"]
            return response(views.auth(mode, csrf), headers=[self.cookie(token)])

        username = form.get("username", "").strip().lower()
        password = form.get("password", "")

        def invalid(message, status=400):
            return response(views.auth(mode, session["csrf"], message), status)

        if not USERNAME.fullmatch(username) or not 1 <= len(password) <= 128:
            return invalid("Enter a valid username and password.")
        account = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if mode == "signup":
            if len(password) < 12 or account:
                return invalid("Use an available username and a password of at least 12 characters.")
            salt = secrets.token_hex(16)
            user_id = db.execute("INSERT INTO users(username, salt, password_hash) VALUES (?, ?, ?)",
                                 (username, salt, password_hash(password, salt))).lastrowid
            self.store.log(db, user_id, "signup")
        else:
            cutoff = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(timespec="microseconds")
            count = db.execute("""SELECT count(*) FROM audit WHERE action = 'login_failed'
                AND target = ? AND occurred_at >= ?""", (username, cutoff)).fetchone()[0]
            if count >= 15:
                return invalid("Too many sign-in attempts. Try again in five minutes.", 429)
            computed = password_hash(password, account["salt"] if account else DUMMY_SALT)
            expected = account["password_hash"] if account else "0" * 128
            if not hmac.compare_digest(computed, expected) or account is None:
                self.store.log(db, account["id"] if account else None, "login_failed", target=username)
                return invalid("Invalid username or password.", 401)
            user_id = account["id"]
        token = self.store.new_session(db, user_id, old)
        self.store.log(db, user_id, "login")
        return redirect("/", [self.cookie(token)])

    def dashboard(self, db, user):
        owned = db.execute("""SELECT id, name, 'owner' AS permission FROM documents
           WHERE owner_id = ? AND blob IS NOT NULL ORDER BY name, id""", (user["user_id"],))
        shared = db.execute("""SELECT d.id, d.name, g.permission FROM grants g
           JOIN documents d ON d.id = g.document_id WHERE g.recipient_id = ? AND d.blob IS NOT NULL
           ORDER BY d.name, d.id""", (user["user_id"],))
        return response(views.dashboard(user, owned, shared))

    def upload(self, db, user, name, data):
        name = re.split(r"[/\\]", name)[-1].strip()
        if not name or len(name) > 180 or any(not char.isprintable() for char in name):
            raise Abort(400, "Choose a file with a valid name.")
        try:
            kind, pages = documents.classify(name, data)
        except ValueError as error:
            raise Abort(400, str(error))
        doc_id = uuid.uuid4().hex
        db.execute("INSERT INTO documents VALUES (?, ?, ?, ?, ?, ?)",
                   (doc_id, user["user_id"], name, kind, data, pages))
        self.store.log(db, user["user_id"], "upload", doc_id)
        return redirect(f"/documents/{doc_id}")

    def document(self, db, user, doc_id, action, page_number, form):
        actor = user["user_id"]
        doc = db.execute("""SELECT d.id, d.name, d.kind, d.pages, d.owner_id,
           d.blob IS NOT NULL AS present, g.permission FROM documents d LEFT JOIN grants g
           ON g.document_id = d.id AND g.recipient_id = ? WHERE d.id = ?""", (actor, doc_id)).fetchone()
        if doc is None:
            raise Abort(404, "Document unavailable.")
        owner = doc["owner_id"] == actor
        manager = owner or user["is_admin"]
        if action in {"share", "revoke", "delete", "audit"} and not manager:
            raise Abort(404, "Document unavailable.")
        if action == "audit":
            return self.audit(db, user, doc)
        permission = "owner" if owner else doc["permission"]
        if not doc["present"] or (permission is None and action not in {"share", "revoke", "delete"}):
            raise Abort(404, "Document unavailable.")
        if action in {"share", "revoke", "delete"}:
            return self.manage(db, user, doc, action, form)
        if action is None:
            shares = db.execute("""SELECT u.username, g.permission FROM grants g
                JOIN users u ON u.id = g.recipient_id WHERE g.document_id = ? ORDER BY u.username""",
                (doc_id,)).fetchall() if manager else None
            return response(views.detail(user, doc, permission, shares))
        if action == "download" and permission not in {"owner", "download"}:
            raise Abort(403, "Your permission allows preview only.")
        number = int(page_number) if page_number else None
        if number and number > doc["pages"]:
            raise Abort(404, "Page unavailable.")
        data = db.execute("SELECT blob FROM documents WHERE id = ?", (doc_id,)).fetchone()["blob"]
        if action == "download":
            self.store.log(db, actor, "download", doc_id)
            return response(data, headers=[("Content-Type", "application/octet-stream"),
                ("Content-Disposition", "attachment; filename*=UTF-8''" + quote(doc["name"], safe=""))])
        try:
            rendered = documents.preview(doc["kind"], data, number)
        except (ValueError, OSError) as error:
            raise Abort(422, str(error))
        markup = (f"<pre>{views.e(rendered)}</pre>" if isinstance(rendered, str) else
                  '<img alt="Document page" src="data:image/png;base64,'
                  + base64.b64encode(rendered).decode("ascii") + '">')
        self.store.log(db, actor, "view", doc_id, detail=f"page {number}")
        return response(views.show_preview(user, doc, number, markup))

    def manage(self, db, user, doc, action, form):
        actor, doc_id = user["user_id"], doc["id"]
        if action == "delete":
            if form.get("confirm") != "yes":
                raise Abort(400, "Confirm deletion first.")
            db.execute("DELETE FROM grants WHERE document_id = ?", (doc_id,))
            db.execute("UPDATE documents SET blob = NULL WHERE id = ?", (doc_id,))
            self.store.log(db, actor, "delete", doc_id)
            return redirect(f"/documents/{doc_id}/audit")
        username = form.get("recipient", "").strip().lower()
        recipient = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if not recipient or recipient["id"] == doc["owner_id"]:
            raise Abort(400, "Choose an existing user other than the owner.")
        if action == "share":
            level = form.get("permission")
            if level not in {"view", "download"}:
                raise Abort(400, "Select a valid permission.")
            db.execute("""INSERT INTO grants VALUES (?, ?, ?)
               ON CONFLICT(document_id, recipient_id) DO UPDATE SET permission = excluded.permission""",
               (doc_id, recipient["id"], level))
            self.store.log(db, actor, "share", doc_id, username, level)
        else:
            changed = db.execute("DELETE FROM grants WHERE document_id = ? AND recipient_id = ?",
                                 (doc_id, recipient["id"])).rowcount
            if changed:
                self.store.log(db, actor, "revoke", doc_id, username)
        return redirect(f"/documents/{doc_id}")

    def audit(self, db, user, doc):
        try:
            self.store.verify(db)
            integrity = True
        except ValueError:
            integrity = False
        entries = db.execute("""SELECT a.*, u.username FROM audit a LEFT JOIN users u
            ON u.id = a.actor_id WHERE document_id = ? ORDER BY seq DESC""", (doc["id"],))
        return response(views.audit(user, doc, entries, integrity), 200 if integrity else 409)


def create_app():
    return Application(production=os.getenv("TRUSTVAULT_PRODUCTION") == "1")

