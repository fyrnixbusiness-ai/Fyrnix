import os
import hmac
import sqlite3
import smtplib
import re
import secrets
import hashlib
import uuid
from email.message import EmailMessage
from functools import wraps
from datetime import datetime, timezone, timedelta
from urllib.parse import urlsplit
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash
from openai import OpenAI
from enquiry_intelligence import build_enquiry_brief, classify_enquiry, detect_language

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.environ.get("DATABASE_PATH", os.path.join(BASE_DIR, "instance", "guestflow.db"))
app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", "development-only-change-me"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "true").lower() == "true",
    MAX_CONTENT_LENGTH=1_000_000,
)
csrf = CSRFProtect(app)


@app.after_request
def add_security_headers(response):
    """Apply browser security headers consistently to every response."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Content-Security-Policy", "frame-ancestors 'none'")
    if request.is_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return response
if os.environ.get("RENDER") and not os.environ.get("SECRET_KEY"):
    raise RuntimeError("Set a strong SECRET_KEY in the hosting environment.")

def db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS companies (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          slug TEXT NOT NULL UNIQUE,
          status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended')),
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS users (
          id TEXT PRIMARY KEY,
          company_id TEXT NOT NULL REFERENCES companies(id),
          email TEXT NOT NULL,
          display_name TEXT NOT NULL,
          password_hash TEXT NOT NULL,
          role TEXT NOT NULL CHECK(role IN ('owner','admin','agent','viewer')),
          active INTEGER NOT NULL DEFAULT 1,
          created_at TEXT NOT NULL,
          UNIQUE(company_id,email)
        );
        CREATE INDEX IF NOT EXISTS idx_users_company ON users(company_id, active);
        CREATE TABLE IF NOT EXISTS invitations (
          id TEXT PRIMARY KEY,
          company_id TEXT NOT NULL REFERENCES companies(id),
          email TEXT NOT NULL,
          display_name TEXT NOT NULL,
          role TEXT NOT NULL CHECK(role IN ('admin','agent','viewer')),
          token_hash TEXT NOT NULL UNIQUE,
          expires_at TEXT NOT NULL,
          accepted_at TEXT,
          created_by TEXT NOT NULL REFERENCES users(id),
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_invitations_company ON invitations(company_id, expires_at);
        CREATE TABLE IF NOT EXISTS enquiries (
          id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT NOT NULL,
          subject TEXT NOT NULL, message TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new',
          draft TEXT, created_at TEXT NOT NULL, assigned_to TEXT
        );
        CREATE TABLE IF NOT EXISTS knowledge (
          id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, content TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS reply_templates (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, subject TEXT NOT NULL DEFAULT '', body TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS activity (
          id INTEGER PRIMARY KEY AUTOINCREMENT, enquiry_id INTEGER, action TEXT NOT NULL,
          details TEXT, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS enquiry_tasks (
          id INTEGER PRIMARY KEY AUTOINCREMENT, enquiry_id INTEGER NOT NULL,
          title TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS internal_notes (
          id INTEGER PRIMARY KEY AUTOINCREMENT, enquiry_id INTEGER NOT NULL,
          note TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS login_attempts (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          ip_address TEXT NOT NULL,
          attempted_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_time
          ON login_attempts(ip_address, attempted_at);
        """)
        # Bootstrap one legacy workspace and its owner. This deliberately does not
        # enable creation of additional companies until every data query is tenant-scoped.
        c.execute(
            "INSERT OR IGNORE INTO companies(id,name,slug,status,created_at) VALUES(?,?,?,?,?)",
            ("legacy-company", os.environ.get("COMPANY_NAME", "GuestFlow Workspace"),
             "legacy-workspace", "active", now()),
        )
        admin_email = os.environ.get("ADMIN_EMAIL", "").strip().lower()
        admin_hash = os.environ.get("ADMIN_PASSWORD_HASH", "")
        admin_password = os.environ.get("ADMIN_PASSWORD", "")
        if admin_email and (admin_hash or admin_password):
            existing_owner = c.execute(
                "SELECT id FROM users WHERE company_id=? AND lower(email)=?",
                ("legacy-company", admin_email),
            ).fetchone()
            if not existing_owner:
                c.execute(
                    "INSERT INTO users(id,company_id,email,display_name,password_hash,role,active,created_at) VALUES(?,?,?,?,?,?,1,?)",
                    (str(uuid.uuid4()), "legacy-company", admin_email,
                     os.environ.get("ADMIN_DISPLAY_NAME", "Workspace owner"),
                     admin_hash or generate_password_hash(admin_password), "owner", now()),
                )
        # Tenant ownership columns are backfilled to the original workspace.
        # All workspace queries below must continue to include the authenticated company ID.
        for table in ("enquiries", "knowledge", "reply_templates", "activity", "enquiry_tasks", "internal_notes"):
            table_columns = {row[1] for row in c.execute(f"PRAGMA table_info({table})").fetchall()}
            if "company_id" not in table_columns:
                c.execute(f"ALTER TABLE {table} ADD COLUMN company_id TEXT NOT NULL DEFAULT 'legacy-company'")
            c.execute(f"CREATE INDEX IF NOT EXISTS idx_{table}_company_id ON {table}(company_id)")
        for table in ("enquiries", "knowledge", "reply_templates", "activity", "enquiry_tasks", "internal_notes"):
            c.execute(f"""
                CREATE TRIGGER IF NOT EXISTS trg_{table}_company_insert
                BEFORE INSERT ON {table}
                WHEN NOT EXISTS (SELECT 1 FROM companies WHERE id=NEW.company_id)
                BEGIN SELECT RAISE(ABORT, 'invalid company ownership'); END
            """)
            c.execute(f"""
                CREATE TRIGGER IF NOT EXISTS trg_{table}_company_update
                BEFORE UPDATE OF company_id ON {table}
                WHEN NOT EXISTS (SELECT 1 FROM companies WHERE id=NEW.company_id)
                BEGIN SELECT RAISE(ABORT, 'invalid company ownership'); END
            """)
        for table in ("activity", "enquiry_tasks", "internal_notes"):
            c.execute(f"""
                CREATE TRIGGER IF NOT EXISTS trg_{table}_parent_insert
                BEFORE INSERT ON {table}
                WHEN NEW.enquiry_id IS NOT NULL AND NOT EXISTS (
                    SELECT 1 FROM enquiries WHERE id=NEW.enquiry_id AND company_id=NEW.company_id
                )
                BEGIN SELECT RAISE(ABORT, 'cross-company parent reference'); END
            """)
        columns = {row[1] for row in c.execute("PRAGMA table_info(enquiries)").fetchall()}
        # Migrate the former pseudo-status: a saved draft is work in progress, not a workflow state.
        c.execute("UPDATE enquiries SET status='in_progress' WHERE status='draft'")
        for name, declaration in {
            "priority": "TEXT NOT NULL DEFAULT 'normal'",
            "category": "TEXT NOT NULL DEFAULT 'Other'",
            "destination": "TEXT NOT NULL DEFAULT ''",
            "travel_date": "TEXT NOT NULL DEFAULT ''",
            "follow_up_at": "TEXT NOT NULL DEFAULT ''",
            "has_missing_info": "INTEGER NOT NULL DEFAULT 1",
            "language": "TEXT NOT NULL DEFAULT 'English / unknown (estimated)'",
            "assigned_user_id": "TEXT"
        }.items():
            if name not in columns:
                c.execute(f"ALTER TABLE enquiries ADD COLUMN {name} {declaration}")
        c.executescript("""
            CREATE TRIGGER IF NOT EXISTS trg_enquiry_assignment_insert
            BEFORE INSERT ON enquiries
            WHEN NEW.assigned_user_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM users WHERE id=NEW.assigned_user_id AND company_id=NEW.company_id
            )
            BEGIN SELECT RAISE(ABORT, 'cross-company assignment'); END;
            CREATE TRIGGER IF NOT EXISTS trg_enquiry_assignment_update
            BEFORE UPDATE OF assigned_user_id, company_id ON enquiries
            WHEN NEW.assigned_user_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM users WHERE id=NEW.assigned_user_id AND company_id=NEW.company_id
            )
            BEGIN SELECT RAISE(ABORT, 'cross-company assignment'); END;
        """)
        if c.execute("SELECT COUNT(*) FROM knowledge").fetchone()[0] == 0:
            c.execute("INSERT INTO knowledge(title,content,updated_at) VALUES(?,?,?)",
                      ("Company information", "Add verified company information here before generating replies.", now()))
        default_templates = [
            ("General enquiry", "", "Thank you for contacting us. We have received your enquiry and will get back to you as soon as possible."),
            ("Availability request", "", "Thank you for your interest. We will check the requested dates and confirm availability once it has been verified."),
            ("Price quotation", "", "Thank you for your enquiry. We will prepare a quotation based on the confirmed details and get back to you."),
            ("Missing information", "", "Thank you for your message. Could you please provide a little more information so we can assist you accurately?"),
            ("Booking confirmation", "", "Thank you for booking with us. Confirmed booking reference: [verified reference]. Confirmed date and details: [verified booking details]. Use only after the booking has been verified."),
            ("Follow-up", "", "We are following up on your enquiry. Please let us know if you would still like assistance or if your plans have changed."),
            ("Booking changes", "", "Thank you for letting us know about the requested change. We will check whether it can be accommodated and confirm once verified."),
            ("Cancellation", "", "Thank you for contacting us about your cancellation request. We will review the booking details and applicable cancellation terms before confirming the outcome.")
        ]
        for title, subject, body in default_templates:
            exists = c.execute("SELECT 1 FROM reply_templates WHERE lower(title)=lower(?)", (title,)).fetchone()
            if not exists:
                c.execute("INSERT INTO reply_templates(title,subject,body,created_at) VALUES(?,?,?,?)",
                          (title, subject, body, now()))

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def apply_status_action(current, action, has_draft=False):
    """Return the next workflow status for a real operational action."""
    if action == "start_work":
        return "in_progress" if current == "new" else current
    if action == "save_draft":
        return current
    if action == "approve":
        if not has_draft:
            raise ValueError("A reply draft is required before approval.")
        if current != "in_progress":
            raise ValueError("Only an enquiry in progress can be approved.")
        return "approved"
    if action == "edit_draft":
        if current in ("sent", "closed"):
            raise ValueError("A sent or closed enquiry cannot be edited.")
        return "in_progress" if current == "approved" else current
    if action == "send":
        if current != "approved":
            raise ValueError("The reply must be approved before it can be sent.")
        return "sent"
    if action == "close":
        return "closed"
    raise ValueError("Unsupported workflow action.")

def current_company_id():
    return session.get("company_id", "legacy-company")


def log(enquiry_id, action, details="", company_id=None):
    with db() as c:
        c.execute("INSERT INTO activity(enquiry_id,action,details,created_at,company_id) VALUES(?,?,?,?,?)",
                  (enquiry_id, action, details, now(), company_id or current_company_id()))

def is_safe_redirect(target):
    """Allow only same-origin absolute paths for post-login redirects."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return False
    parsed = urlsplit(target)
    return not parsed.scheme and not parsed.netloc


def login_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login", next=request.path))
        return fn(*args, **kwargs)
    return wrapped

def role_required(*allowed_roles):
    def decorator(fn):
        @wraps(fn)
        @login_required
        def wrapped(*args, **kwargs):
            if session.get("role") not in allowed_roles:
                abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return decorator

@app.before_request
def ensure_db():
    init_db()
    if session.get("logged_in"):
        with db() as c:
            user = c.execute(
                "SELECT users.active, users.role, users.company_id, companies.status "
                "FROM users JOIN companies ON companies.id=users.company_id WHERE users.id=?",
                (session.get("user_id"),),
            ).fetchone()
        if (not user or not user["active"] or user["status"] != "active"
                or user["company_id"] != session.get("company_id")):
            session.clear()
            if request.endpoint not in ("login", "product_home", "product_preview", "public_enquiry", "health"):
                return redirect(url_for("login", next=request.path))
        else:
            session["role"] = user["role"]
            if request.method == "POST" and user["role"] == "viewer" and request.endpoint not in ("logout", "public_enquiry"):
                abort(403)

@app.get("/")
def product_home():
    return render_template("product.html")

@app.get("/preview")
def product_preview():
    return render_template("preview.html")

@app.get("/app")
@login_required
def dashboard():
    filters = {k: request.args.get(k, "").strip() for k in ("status", "priority", "category", "from", "to", "destination", "assigned", "missing", "q")}
    clauses, values = ["company_id=?"], [current_company_id()]
    for key, column in (("status", "status"), ("priority", "priority"), ("category", "category"), ("assigned", "assigned_to")):
        if filters[key]:
            clauses.append(column + "=?")
            values.append(filters[key])
    if filters["from"]:
        clauses.append("substr(created_at,1,10)>=?")
        values.append(filters["from"])
    if filters["to"]:
        clauses.append("substr(created_at,1,10)<=?")
        values.append(filters["to"])
    if filters["destination"]:
        clauses.append("destination LIKE ?")
        values.append("%" + filters["destination"] + "%")
    if filters["missing"] == "yes": clauses.append("has_missing_info=1")
    if filters["missing"] == "no": clauses.append("has_missing_info=0")
    if filters["q"]:
        clauses.append("(name LIKE ? OR email LIKE ? OR subject LIKE ? OR message LIKE ?)")
        values.extend(["%" + filters["q"] + "%"] * 4)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    today = datetime.now(timezone.utc).date().isoformat()
    with db() as c:
        counts = {st: c.execute("SELECT COUNT(*) FROM enquiries WHERE company_id=? AND status=?", (current_company_id(), st)).fetchone()[0] for st in ("new", "in_progress", "approved", "sent", "closed")}
        items = c.execute("SELECT * FROM enquiries" + where + " ORDER BY CASE priority WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 ELSE 2 END, id DESC LIMIT 100", values).fetchall()
        total = c.execute("SELECT COUNT(*) FROM enquiries WHERE company_id=?", (current_company_id(),)).fetchone()[0]
        knowledge_count = c.execute("SELECT COUNT(*) FROM knowledge WHERE company_id=?", (current_company_id(),)).fetchone()[0]
        recent_activity = c.execute("SELECT activity.*, enquiries.name AS customer_name FROM activity LEFT JOIN enquiries ON enquiries.id=activity.enquiry_id AND enquiries.company_id=? WHERE activity.company_id=? ORDER BY activity.id DESC LIMIT 6", (current_company_id(), current_company_id())).fetchall()
        categories = [r[0] for r in c.execute("SELECT DISTINCT category FROM enquiries WHERE company_id=? ORDER BY category", (current_company_id(),)).fetchall()]
        assignees = [r[0] for r in c.execute("SELECT DISTINCT assigned_to FROM enquiries WHERE company_id=? AND assigned_to IS NOT NULL AND assigned_to!='' ORDER BY assigned_to", (current_company_id(),)).fetchall()]
        followups = c.execute("SELECT id,name,subject,follow_up_at,priority FROM enquiries WHERE company_id=? AND follow_up_at!='' AND status NOT IN ('sent','closed') ORDER BY follow_up_at LIMIT 8", (current_company_id(),)).fetchall()
        due_followups = c.execute("SELECT id,name,subject,follow_up_at,priority FROM enquiries WHERE company_id=? AND follow_up_at!='' AND follow_up_at<=? AND status NOT IN ('sent','closed') ORDER BY follow_up_at LIMIT 8", (current_company_id(), today)).fetchall()
    return render_template("dashboard.html", counts=counts, enquiries=items, total=total, knowledge_count=knowledge_count, recent_activity=recent_activity, filters=filters, categories=categories, assignees=assignees, followups=followups, due_followups=due_followups, today=today)

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        client_ip = request.remote_addr or "unknown"
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=15)).isoformat(timespec="seconds")
        with db() as c:
            c.execute("DELETE FROM login_attempts WHERE attempted_at < ?", (cutoff,))
            recent_failures = c.execute(
                "SELECT COUNT(*) FROM login_attempts WHERE ip_address=? AND attempted_at>=?",
                (client_ip, cutoff),
            ).fetchone()[0]
        if recent_failures >= 10:
            flash("Too many sign-in attempts. Please wait 15 minutes before trying again.", "error")
            return render_template("login.html"), 429
        submitted_email = request.form.get("email", "").strip().lower()
        submitted_password = request.form.get("password", "")
        with db() as c:
            user = c.execute(
                "SELECT users.*, companies.status AS company_status FROM users "
                "JOIN companies ON companies.id=users.company_id "
                "WHERE lower(users.email)=? AND users.active=1 ORDER BY users.created_at LIMIT 1",
                (submitted_email,),
            ).fetchone()
        valid = False
        if user and user["company_status"] == "active":
            try:
                valid = check_password_hash(user["password_hash"], submitted_password)
            except (ValueError, TypeError):
                app.logger.warning("Stored user password hash is invalid; refusing authentication.")
        if valid:
            with db() as c:
                c.execute("DELETE FROM login_attempts WHERE ip_address=?", (client_ip,))
            session.clear()
            session.permanent = True
            session["logged_in"] = True
            session["user_id"] = user["id"]
            session["company_id"] = user["company_id"]
            session["role"] = user["role"]
            session["display_name"] = user["display_name"]
            next_url = request.args.get("next", "")
            return redirect(next_url if is_safe_redirect(next_url) else url_for("dashboard"))
        with db() as c:
            c.execute("INSERT INTO login_attempts(ip_address, attempted_at) VALUES(?,?)", (client_ip, now()))
        flash("Invalid email or password.", "error")
    return render_template("login.html")

@app.post("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.post("/enquiry/<int:eid>/task")
@login_required
def add_task(eid):
    title = request.form.get("title", "").strip()[:240]
    if title:
        with db() as c:
            if not c.execute("SELECT 1 FROM enquiries WHERE id=? AND company_id=?", (eid, current_company_id())).fetchone(): abort(404)
            c.execute("INSERT INTO enquiry_tasks(enquiry_id,title,created_at,company_id) VALUES(?,?,?,?)", (eid, title, now(), current_company_id()))
        log(eid, "task_added", title)
    return redirect(url_for("enquiry_detail", eid=eid))


@app.post("/enquiry/<int:eid>/tasks-from-brief")
@login_required
def tasks_from_brief(eid):
    with db() as c:
        item = c.execute("SELECT * FROM enquiries WHERE id=? AND company_id=?", (eid, current_company_id())).fetchone()
        if not item: abort(404)
        brief = build_enquiry_brief(item)
        existing = {r[0] for r in c.execute("SELECT title FROM enquiry_tasks WHERE enquiry_id=? AND company_id=?", (eid, current_company_id())).fetchall()}
        for title in brief["actions"]:
            if title not in existing:
                c.execute("INSERT INTO enquiry_tasks(enquiry_id,title,created_at,company_id) VALUES(?,?,?,?)", (eid, title, now(), current_company_id()))
    log(eid, "brief_tasks_created", "Suggested operational actions added to the task list")
    return redirect(url_for("enquiry_detail", eid=eid))


@app.post("/task/<int:tid>/toggle")
@login_required
def toggle_task(tid):
    with db() as c:
        task = c.execute("SELECT * FROM enquiry_tasks WHERE id=? AND company_id=?", (tid, current_company_id())).fetchone()
        if not task: abort(404)
        c.execute("UPDATE enquiry_tasks SET done=? WHERE id=? AND company_id=?", (0 if task["done"] else 1, tid, current_company_id()))
    log(task["enquiry_id"], "task_updated", task["title"])
    return redirect(url_for("enquiry_detail", eid=task["enquiry_id"]))


@app.post("/enquiry/<int:eid>/note")
@login_required
def add_internal_note(eid):
    note = request.form.get("note", "").strip()[:3000]
    with db() as c:
        if not c.execute("SELECT 1 FROM enquiries WHERE id=? AND company_id=?", (eid, current_company_id())).fetchone(): abort(404)
        if note:
            c.execute("INSERT INTO internal_notes(enquiry_id,note,created_at,company_id) VALUES(?,?,?,?)", (eid, note, now(), current_company_id()))
    log(eid, "internal_note_added", "Internal team note")
    return redirect(url_for("enquiry_detail", eid=eid))


@app.post("/enquiry/<int:eid>/manage")
@login_required
def manage_enquiry(eid):
    priority = request.form.get("priority", "normal")
    assigned_user_id = request.form.get("assigned_user_id", "").strip()
    follow_up = request.form.get("follow_up_at", "").strip()[:10]
    if priority not in ("low", "normal", "high", "urgent"): abort(400)
    if follow_up and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", follow_up): abort(400)
    with db() as c:
        assigned = ""
        if assigned_user_id:
            assignee = c.execute(
                "SELECT display_name FROM users WHERE id=? AND company_id=? AND active=1",
                (assigned_user_id, current_company_id()),
            ).fetchone()
            if not assignee:
                abort(400)
            assigned = assignee["display_name"]
        cur = c.execute(
            "UPDATE enquiries SET priority=?,assigned_to=?,assigned_user_id=?,follow_up_at=? WHERE id=? AND company_id=?",
            (priority, assigned, assigned_user_id or None, follow_up, eid, current_company_id()),
        )
    if not cur.rowcount: abort(404)
    log(eid, "details_updated", "Priority, assignment and follow-up updated")
    return redirect(url_for("enquiry_detail", eid=eid))


@app.post("/enquiry/<int:eid>/approve")
@login_required
def approve_enquiry(eid):
    with db() as c:
        item = c.execute("SELECT * FROM enquiries WHERE id=? AND company_id=?", (eid, current_company_id())).fetchone()
        if not item: abort(404)
        try:
            next_status = apply_status_action(item["status"], "approve", bool(item["draft"]))
        except ValueError as exc:
            flash(str(exc), "error")
            return redirect(url_for("enquiry_detail", eid=eid))
        c.execute("UPDATE enquiries SET status=? WHERE id=? AND company_id=?", (next_status, eid, current_company_id()))
    log(eid, "approved", "Reply explicitly approved by a team member")
    flash("Reply approved. It has not been sent.", "success")
    return redirect(url_for("enquiry_detail", eid=eid))


@app.post("/enquiry/<int:eid>/close")
@login_required
def close_enquiry(eid):
    with db() as c:
        item = c.execute("SELECT status FROM enquiries WHERE id=? AND company_id=?", (eid, current_company_id())).fetchone()
        if not item: abort(404)
        next_status = apply_status_action(item["status"], "close")
        c.execute("UPDATE enquiries SET status=? WHERE id=? AND company_id=?", (next_status, eid, current_company_id()))
    log(eid, "closed", "Enquiry closed by a team member")
    flash("Enquiry closed.", "success")
    return redirect(url_for("enquiry_detail", eid=eid))


@app.route("/enquiry/new", methods=["GET", "POST"])
def public_enquiry():
    if request.method == "POST":
        name, email = request.form.get("name", "").strip(), request.form.get("email", "").strip()
        subject, message = request.form.get("subject", "").strip(), request.form.get("message", "").strip()
        if not all((name, email, subject, message)) or len(message) > 10000:
            flash("Please complete all fields.", "error")
            return render_template("public_form.html")
        with db() as c:
            category = classify_enquiry(subject + " " + message)
            language = detect_language(message)
            priority = "high" if re.search(r"\b(urgent|asap|today|tomorrow|soon)\b", message, re.I) else "normal"
            destination = next((d for d in ("Golden Circle", "Reykjavik", "South Coast", "Northern Lights") if d.lower() in message.lower()), "")
            travel_date = next(iter(re.findall(r"\b(?:\d{1,2}[./-]\d{1,2}(?:[./-]\d{2,4})?|\d{1,2}\s+[A-Za-z]+(?:\s+\d{4})?)\b", message)), "")
            cur = c.execute("INSERT INTO enquiries(name,email,subject,message,created_at,category,priority,destination,travel_date,has_missing_info,language,company_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                            (name, email, subject, message, now(), category, priority, destination, travel_date, 1, language, "legacy-company"))
            eid = cur.lastrowid
            saved_item = c.execute("SELECT * FROM enquiries WHERE id=? AND company_id=?", (eid, "legacy-company")).fetchone()
            brief = build_enquiry_brief(saved_item)
            c.execute("UPDATE enquiries SET has_missing_info=? WHERE id=? AND company_id=?", (1 if brief["missing"] else 0, eid, "legacy-company"))
        # The public form is currently the intake channel for the single legacy workspace.
        # It must not inherit a different authenticated workspace from the visitor's session.
        log(eid, "received", "Submitted through the enquiry form", company_id="legacy-company")
        return render_template("submitted.html")
    return render_template("public_form.html")

@app.get("/enquiry/<int:eid>")
@login_required
def enquiry_detail(eid):
    with db() as c:
        item = c.execute("SELECT * FROM enquiries WHERE id=? AND company_id=?", (eid, current_company_id())).fetchone()
        if not item: abort(404)
        if item["status"] == "new":
            next_status = apply_status_action(item["status"], "start_work")
            c.execute("UPDATE enquiries SET status=? WHERE id=? AND company_id=?", (next_status, eid, current_company_id()))
            c.execute("INSERT INTO activity(enquiry_id,action,details,created_at,company_id) VALUES(?,?,?,?,?)",
                      (eid, "work_started", "Enquiry opened by a team member", now(), current_company_id()))
            item = c.execute("SELECT * FROM enquiries WHERE id=? AND company_id=?", (eid, current_company_id())).fetchone()
        activities = c.execute("SELECT * FROM activity WHERE enquiry_id=? AND company_id=? ORDER BY id DESC", (eid, current_company_id())).fetchall()
        templates = c.execute("SELECT * FROM reply_templates WHERE company_id=? ORDER BY title", (current_company_id(),)).fetchall()
        tasks = c.execute("SELECT * FROM enquiry_tasks WHERE enquiry_id=? AND company_id=? ORDER BY done,id", (eid, current_company_id())).fetchall()
        notes = c.execute("SELECT * FROM internal_notes WHERE enquiry_id=? AND company_id=? ORDER BY id DESC", (eid, current_company_id())).fetchall()
        team_members = c.execute(
            "SELECT id,display_name,role FROM users WHERE company_id=? AND active=1 ORDER BY display_name",
            (current_company_id(),),
        ).fetchall()
    brief = build_enquiry_brief(item)
    return render_template("detail.html", enquiry=item, activities=activities, templates=templates, tasks=tasks, notes=notes, brief=brief, team_members=team_members)

@app.post("/enquiry/<int:eid>/draft")
@login_required
def generate_draft(eid):
    with db() as c:
        item = c.execute("SELECT * FROM enquiries WHERE id=? AND company_id=?", (eid, current_company_id())).fetchone()
        facts = c.execute("SELECT title,content FROM knowledge WHERE company_id=? ORDER BY id", (current_company_id(),)).fetchall()
    if not item: abort(404)
    if not os.environ.get("OPENAI_API_KEY"):
        flash("AI is not configured. Add OPENAI_API_KEY in your hosting environment.", "error")
        return redirect(url_for("enquiry_detail", eid=eid))
    context = "\n\n".join(f"{x['title']}: {x['content']}" for x in facts)
    try:
        client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])
        response = client.responses.create(
            model=os.environ.get("OPENAI_MODEL", "gpt-4.1-mini"),
            input=f"""You draft customer-service replies for a tourism company.
Use only the verified company facts below. Never invent availability, prices, booking status,
policies, opening hours, or promises. If information is missing, ask a concise follow-up question.
Write a warm, professional reply in English.

VERIFIED COMPANY FACTS:
{context}

CUSTOMER:
Name: {item['name']}
Subject: {item['subject']}
Message: {item['message']}

Return only the proposed email reply."""
        )
        draft = response.output_text.strip()
        with db() as c:
            current = c.execute("SELECT status FROM enquiries WHERE id=? AND company_id=?", (eid, current_company_id())).fetchone()
            if not current: abort(404)
            next_status = apply_status_action(current["status"], "edit_draft")
            c.execute("UPDATE enquiries SET draft=?,status=? WHERE id=? AND company_id=?", (draft, next_status, eid, current_company_id()))
        log(eid, "draft_created", "AI generated a draft; human review required. Any previous approval was reset.")
        flash("Draft created. Review it before sending.", "success")
    except Exception as exc:
        app.logger.exception("Draft generation failed")
        flash("Could not generate a draft. Check the AI configuration.", "error")
    return redirect(url_for("enquiry_detail", eid=eid))

@app.post("/enquiry/<int:eid>/save")
@login_required
def save_draft(eid):
    draft = request.form.get("draft", "").strip()
    with db() as c:
        item = c.execute("SELECT status FROM enquiries WHERE id=? AND company_id=?", (eid, current_company_id())).fetchone()
        if not item: abort(404)
        try:
            next_status = apply_status_action(item["status"], "edit_draft")
        except ValueError as exc:
            flash(str(exc), "error")
            return redirect(url_for("enquiry_detail", eid=eid))
        c.execute("UPDATE enquiries SET draft=?,status=? WHERE id=? AND company_id=?", (draft, next_status, eid, current_company_id()))
    log(eid, "draft_edited", "Draft edited by a team member. Any previous approval was reset.")
    flash("Draft saved.", "success")
    return redirect(url_for("enquiry_detail", eid=eid))

@app.post("/enquiry/<int:eid>/send")
@login_required
def send_reply(eid):
    with db() as c:
        item = c.execute("SELECT * FROM enquiries WHERE id=? AND company_id=?", (eid, current_company_id())).fetchone()
    if not item: abort(404)
    required = ["SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "FROM_EMAIL"]
    if item["status"] != "approved":
        flash("Approve the reply before sending it. Saving a draft does not approve it.", "error")
        return redirect(url_for("enquiry_detail", eid=eid))
    if not item["draft"] or any(not os.environ.get(k) for k in required):
        flash("A draft and complete SMTP settings are required before sending.", "error")
        return redirect(url_for("enquiry_detail", eid=eid))
    try:
        msg = EmailMessage()
        msg["Subject"] = "Re: " + item["subject"]
        msg["From"] = os.environ["FROM_EMAIL"]
        msg["To"] = item["email"]
        msg.set_content(item["draft"])
        port = int(os.environ.get("SMTP_PORT", "587"))
        with smtplib.SMTP(os.environ["SMTP_HOST"], port, timeout=20) as server:
            if os.environ.get("SMTP_USE_TLS", "true").lower() == "true":
                server.starttls()
            server.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
            server.send_message(msg)
        with db() as c:
            c.execute("UPDATE enquiries SET status=? WHERE id=? AND company_id=?", (apply_status_action(item["status"], "send"), eid, current_company_id()))
        log(eid, "sent", "Reply sent by SMTP after human action")
        flash("Reply sent.", "success")
    except Exception:
        app.logger.exception("Email send failed")
        flash("Email could not be sent. Check SMTP settings.", "error")
    return redirect(url_for("enquiry_detail", eid=eid))

@app.route("/knowledge", methods=["GET", "POST"])
@login_required
def knowledge_base():
    if request.method == "POST":
        title, content = request.form.get("title", "").strip(), request.form.get("content", "").strip()
        if title and content:
            with db() as c:
                c.execute("INSERT INTO knowledge(title,content,updated_at,company_id) VALUES(?,?,?,?)", (title, content, now(), current_company_id()))
            flash("Knowledge entry added.", "success")
        return redirect(url_for("knowledge_base"))
    with db() as c:
        entries = c.execute("SELECT * FROM knowledge WHERE company_id=? ORDER BY id DESC", (current_company_id(),)).fetchall()
    return render_template("knowledge.html", entries=entries)

@app.post("/knowledge/<int:kid>/delete")
@login_required
def delete_knowledge(kid):
    with db() as c:
        c.execute("DELETE FROM knowledge WHERE id=? AND company_id=?", (kid, current_company_id()))
    flash("Knowledge entry deleted.", "success")
    return redirect(url_for("knowledge_base"))


@app.get("/customers")
@login_required
def customers():
    with db() as c:
        people = c.execute("SELECT email, MAX(name) AS name, COUNT(*) AS enquiries, MAX(created_at) AS last_seen, MAX(id) AS latest_id, SUM(CASE WHEN status NOT IN ('sent','closed') THEN 1 ELSE 0 END) AS open_items FROM enquiries WHERE company_id=? GROUP BY lower(email) ORDER BY last_seen DESC", (current_company_id(),)).fetchall()
    return render_template("customers.html", customers=people)


@app.get("/customer/<path:email>")
@login_required
def customer_detail(email):
    with db() as c:
        enquiries = c.execute("SELECT * FROM enquiries WHERE lower(email)=lower(?) AND company_id=? ORDER BY id DESC", (email, current_company_id())).fetchall()
        activities = c.execute("SELECT activity.*, enquiries.name AS customer_name, enquiries.subject AS enquiry_subject FROM activity JOIN enquiries ON enquiries.id=activity.enquiry_id AND enquiries.company_id=activity.company_id WHERE lower(enquiries.email)=lower(?) AND activity.company_id=? ORDER BY activity.id DESC", (email, current_company_id())).fetchall()
    if not enquiries: abort(404)
    return render_template("customer_detail.html", customer=enquiries[0], enquiries=enquiries, activities=activities)


@app.route("/templates", methods=["GET", "POST"])
@login_required
def reply_templates():
    if request.method == "POST":
        title=request.form.get("title","").strip()
        subject=request.form.get("subject","").strip()
        body=request.form.get("body","").strip()
        if title and body:
            with db() as c:
                c.execute("INSERT INTO reply_templates(title,subject,body,created_at,company_id) VALUES(?,?,?,?,?)",(title[:120],subject[:200],body[:5000],now(),current_company_id()))
            flash("Reply template saved.","success")
        else:
            flash("A template name and reply body are required.","error")
        return redirect(url_for("reply_templates"))
    with db() as c:
        templates=c.execute("SELECT * FROM reply_templates WHERE company_id=? ORDER BY id DESC", (current_company_id(),)).fetchall()
    return render_template("templates.html",templates=templates)

@app.post("/templates/<int:tid>/delete")
@login_required
def delete_reply_template(tid):
    with db() as c:
        c.execute("DELETE FROM reply_templates WHERE id=? AND company_id=?",(tid, current_company_id()))
    flash("Reply template deleted.","success")
    return redirect(url_for("reply_templates"))

@app.get("/analytics")
@login_required
def analytics():
    with db() as c:
        total=c.execute("SELECT COUNT(*) FROM enquiries WHERE company_id=?", (current_company_id(),)).fetchone()[0]
        counts={st:c.execute("SELECT COUNT(*) FROM enquiries WHERE company_id=? AND status=?",(current_company_id(),st)).fetchone()[0] for st in ("new","in_progress","approved","sent","closed")}
        daily=c.execute("SELECT substr(created_at,1,10) AS day, COUNT(*) AS total FROM enquiries WHERE company_id=? GROUP BY day ORDER BY day DESC LIMIT 7", (current_company_id(),)).fetchall()
        knowledge_count=c.execute("SELECT COUNT(*) FROM knowledge WHERE company_id=?", (current_company_id(),)).fetchone()[0]
        customer_count=c.execute("SELECT COUNT(DISTINCT lower(email)) FROM enquiries WHERE company_id=?", (current_company_id(),)).fetchone()[0]
        priority_counts={p:c.execute("SELECT COUNT(*) FROM enquiries WHERE company_id=? AND priority=?",(current_company_id(),p)).fetchone()[0] for p in ("urgent","high","normal","low")}
        category_counts=c.execute("SELECT category,COUNT(*) AS total FROM enquiries WHERE company_id=? GROUP BY category ORDER BY total DESC", (current_company_id(),)).fetchall()
    return render_template("analytics.html",total=total,counts=counts,daily=list(reversed(daily)),knowledge_count=knowledge_count,customer_count=customer_count,priority_counts=priority_counts,category_counts=category_counts)

@app.get("/settings")
@login_required
def settings():
    checks=[
      ("AI drafting",bool(os.environ.get("OPENAI_API_KEY")),"Requires an API key and may incur usage charges."),
      ("Outgoing email",all(os.environ.get(k) for k in ("SMTP_HOST","SMTP_USER","SMTP_PASSWORD","FROM_EMAIL")),"SMTP must be configured before replies can be sent."),
      ("Admin login",bool(os.environ.get("ADMIN_EMAIL") and (os.environ.get("ADMIN_PASSWORD_HASH") or os.environ.get("ADMIN_PASSWORD"))),"Prefer ADMIN_PASSWORD_HASH; plaintext ADMIN_PASSWORD remains temporarily supported for legacy deployments."),
      ("Persistent database",bool(os.environ.get("DATABASE_PATH")) and not os.environ.get("DATABASE_PATH", "").startswith("/tmp/"),"A configured path alone does not guarantee persistence; a persistent disk or managed database is required."),
      ("Inbound email",False,"Gmail / Outlook mailbox ingestion is not connected."),
      ("Team accounts",True,"Company owner/admin can invite employees with admin, agent or read-only viewer roles. Only the legacy workspace is enabled; multi-company tenant isolation is not yet released."),
      ("Backups",False,"No automated off-site backup destination is configured."),
      ("Enquiry Brief",True,"Rule-based extraction is available without an AI API key; verify every extracted detail."),
      ("Dashboard follow-up alerts",True,"Due and overdue follow-ups appear in the dashboard; external email or push notifications are not configured.")
    ]
    return render_template("settings.html",checks=checks)


@app.route("/team", methods=["GET", "POST"])
@role_required("owner", "admin")
def team():
    invite_url = None
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        display_name = request.form.get("display_name", "").strip()[:120]
        role = request.form.get("role", "agent")
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email) or not display_name or role not in ("admin", "agent", "viewer"):
            abort(400)
        if role == "admin" and session.get("role") != "owner":
            abort(403)
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        expires = (datetime.now(timezone.utc) + timedelta(hours=48)).isoformat(timespec="seconds")
        try:
            with db() as c:
                existing = c.execute(
                    "SELECT 1 FROM users WHERE company_id=? AND lower(email)=?",
                    (session["company_id"], email),
                ).fetchone()
                pending = c.execute(
                    "SELECT 1 FROM invitations WHERE company_id=? AND lower(email)=? AND accepted_at IS NULL AND expires_at>?",
                    (session["company_id"], email, now()),
                ).fetchone()
                if existing or pending:
                    flash("This email already has an account or a pending invitation.", "error")
                else:
                    c.execute(
                        "INSERT INTO invitations(id,company_id,email,display_name,role,token_hash,expires_at,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                        (str(uuid.uuid4()), session["company_id"], email, display_name, role,
                         token_hash, expires, session["user_id"], now()),
                    )
                    invite_url = url_for("accept_invitation", token=token, _external=True)
        except sqlite3.IntegrityError:
            flash("Could not create the invitation. Please try again.", "error")
    with db() as c:
        members = c.execute(
            "SELECT id,email,display_name,role,active,created_at FROM users WHERE company_id=? ORDER BY CASE role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 WHEN 'agent' THEN 2 ELSE 3 END, display_name",
            (session["company_id"],),
        ).fetchall()
        invitations = c.execute(
            "SELECT email,display_name,role,expires_at FROM invitations WHERE company_id=? AND accepted_at IS NULL AND expires_at>? ORDER BY created_at DESC",
            (session["company_id"], now()),
        ).fetchall()
    return render_template("team.html", members=members, invitations=invitations, invite_url=invite_url)


@app.route("/invite/<token>", methods=["GET", "POST"])
def accept_invitation(token):
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with db() as c:
        invitation = c.execute(
            "SELECT invitations.*, companies.status AS company_status FROM invitations "
            "JOIN companies ON companies.id=invitations.company_id "
            "WHERE invitations.token_hash=? AND invitations.accepted_at IS NULL AND invitations.expires_at>?",
            (token_hash, now()),
        ).fetchone()
    if not invitation or invitation["company_status"] != "active":
        abort(404)
    if request.method == "POST":
        password = request.form.get("password", "")
        confirmation = request.form.get("confirm_password", "")
        if len(password) < 12 or password != confirmation:
            flash("Use a password of at least 12 characters and confirm it correctly.", "error")
            return render_template("accept_invitation.html", invitation=invitation)
        with db() as c:
            c.execute("BEGIN IMMEDIATE")
            current = c.execute(
                "SELECT * FROM invitations WHERE id=? AND accepted_at IS NULL AND expires_at>?",
                (invitation["id"], now()),
            ).fetchone()
            if not current:
                abort(404)
            c.execute(
                "INSERT INTO users(id,company_id,email,display_name,password_hash,role,active,created_at) VALUES(?,?,?,?,?,?,1,?)",
                (str(uuid.uuid4()), current["company_id"], current["email"], current["display_name"],
                 generate_password_hash(password), current["role"], now()),
            )
            c.execute("UPDATE invitations SET accepted_at=? WHERE id=? AND accepted_at IS NULL", (now(), current["id"]))
        flash("Your team account is ready. You can now sign in.", "success")
        return redirect(url_for("login"))
    return render_template("accept_invitation.html", invitation=invitation)

@app.post("/team/<user_id>/toggle")
@role_required("owner", "admin")
def toggle_team_member(user_id):
    if user_id == session.get("user_id"):
        abort(400)
    with db() as c:
        target = c.execute(
            "SELECT id,role,active FROM users WHERE id=? AND company_id=?",
            (user_id, session["company_id"]),
        ).fetchone()
        if not target or target["role"] == "owner":
            abort(404)
        if session.get("role") == "admin" and target["role"] == "admin":
            abort(403)
        c.execute("UPDATE users SET active=? WHERE id=?", (0 if target["active"] else 1, user_id))
    return redirect(url_for("team"))


@app.post("/team/<user_id>/role")
@role_required("owner", "admin")
def update_team_role(user_id):
    new_role = request.form.get("role", "")
    if new_role not in ("admin", "agent", "viewer") or user_id == session.get("user_id"):
        abort(400)
    with db() as c:
        target = c.execute(
            "SELECT id,role FROM users WHERE id=? AND company_id=?",
            (user_id, session["company_id"]),
        ).fetchone()
        if not target or target["role"] == "owner":
            abort(404)
        if session.get("role") == "admin" and (target["role"] == "admin" or new_role == "admin"):
            abort(403)
        c.execute("UPDATE users SET role=? WHERE id=?", (new_role, user_id))
    return redirect(url_for("team"))


@app.get("/health")
def health():
    try:
        with db() as c:
            c.execute("SELECT 1").fetchone()
        return {"status": "ok", "database": "ok"}
    except Exception:
        app.logger.exception("Health check failed")
        return {"status": "error", "database": "unavailable"}, 503
    
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)
