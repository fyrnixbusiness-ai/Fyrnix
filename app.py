import os
import hmac
import sqlite3
import smtplib
import re
from email.message import EmailMessage
from functools import wraps
from datetime import datetime, timezone, timedelta
from urllib.parse import urlsplit
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash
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
    return conn

def init_db():
    with db() as c:
        c.executescript("""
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
            "language": "TEXT NOT NULL DEFAULT 'English / unknown (estimated)'"
        }.items():
            if name not in columns:
                c.execute(f"ALTER TABLE enquiries ADD COLUMN {name} {declaration}")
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

def log(enquiry_id, action, details=""):
    with db() as c:
        c.execute("INSERT INTO activity(enquiry_id,action,details,created_at) VALUES(?,?,?,?)",
                  (enquiry_id, action, details, now()))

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

@app.before_request
def ensure_db():
    init_db()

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
    clauses, values = [], []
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
        counts = {st: c.execute("SELECT COUNT(*) FROM enquiries WHERE status=?", (st,)).fetchone()[0] for st in ("new", "in_progress", "approved", "sent", "closed")}
        items = c.execute("SELECT * FROM enquiries" + where + " ORDER BY CASE priority WHEN 'urgent' THEN 0 WHEN 'high' THEN 1 ELSE 2 END, id DESC LIMIT 100", values).fetchall()
        total = c.execute("SELECT COUNT(*) FROM enquiries").fetchone()[0]
        knowledge_count = c.execute("SELECT COUNT(*) FROM knowledge").fetchone()[0]
        recent_activity = c.execute("SELECT activity.*, enquiries.name AS customer_name FROM activity LEFT JOIN enquiries ON enquiries.id=activity.enquiry_id ORDER BY activity.id DESC LIMIT 6").fetchall()
        categories = [r[0] for r in c.execute("SELECT DISTINCT category FROM enquiries ORDER BY category").fetchall()]
        assignees = [r[0] for r in c.execute("SELECT DISTINCT assigned_to FROM enquiries WHERE assigned_to IS NOT NULL AND assigned_to!='' ORDER BY assigned_to").fetchall()]
        followups = c.execute("SELECT id,name,subject,follow_up_at,priority FROM enquiries WHERE follow_up_at!='' AND status NOT IN ('sent','closed') ORDER BY follow_up_at LIMIT 8").fetchall()
        due_followups = c.execute("SELECT id,name,subject,follow_up_at,priority FROM enquiries WHERE follow_up_at!='' AND follow_up_at<=? AND status NOT IN ('sent','closed') ORDER BY follow_up_at LIMIT 8", (today,)).fetchall()
    return render_template("dashboard.html", counts=counts, enquiries=items, total=total, knowledge_count=knowledge_count, recent_activity=recent_activity, filters=filters, categories=categories, assignees=assignees, followups=followups, due_followups=due_followups, today=today)

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        # Apply a rolling-window IP limit before checking credentials.
        # Do not trust X-Forwarded-For unless a trusted proxy is explicitly configured.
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
        email = os.environ.get("ADMIN_EMAIL", "")
        password = os.environ.get("ADMIN_PASSWORD", "")
        password_hash = os.environ.get("ADMIN_PASSWORD_HASH", "")
        submitted_email = request.form.get("email", "").strip().lower()
        submitted_password = request.form.get("password", "")
        password_valid = False
        if password_hash:
            try:
                password_valid = check_password_hash(password_hash, submitted_password)
            except (ValueError, TypeError):
                app.logger.warning("ADMIN_PASSWORD_HASH is invalid; refusing password authentication.")
        elif password:
            # Backward compatibility for existing deployments; migrate to ADMIN_PASSWORD_HASH.
            password_valid = hmac.compare_digest(submitted_password, password)
        if email and (password or password_hash) and hmac.compare_digest(submitted_email, email.strip().lower()) and password_valid:
            with db() as c:
                c.execute("DELETE FROM login_attempts WHERE ip_address=?", (client_ip,))
            session.clear()
            session["logged_in"] = True
            next_url = request.args.get("next", "")
            return redirect(next_url if is_safe_redirect(next_url) else url_for("dashboard"))
        with db() as c:
            c.execute(
                "INSERT INTO login_attempts(ip_address, attempted_at) VALUES(?,?)",
                (client_ip, now()),
            )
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
            if not c.execute("SELECT 1 FROM enquiries WHERE id=?", (eid,)).fetchone(): abort(404)
            c.execute("INSERT INTO enquiry_tasks(enquiry_id,title,created_at) VALUES(?,?,?)", (eid, title, now()))
        log(eid, "task_added", title)
    return redirect(url_for("enquiry_detail", eid=eid))


@app.post("/enquiry/<int:eid>/tasks-from-brief")
@login_required
def tasks_from_brief(eid):
    with db() as c:
        item = c.execute("SELECT * FROM enquiries WHERE id=?", (eid,)).fetchone()
        if not item: abort(404)
        brief = build_enquiry_brief(item)
        existing = {r[0] for r in c.execute("SELECT title FROM enquiry_tasks WHERE enquiry_id=?", (eid,)).fetchall()}
        for title in brief["actions"]:
            if title not in existing:
                c.execute("INSERT INTO enquiry_tasks(enquiry_id,title,created_at) VALUES(?,?,?)", (eid, title, now()))
    log(eid, "brief_tasks_created", "Suggested operational actions added to the task list")
    return redirect(url_for("enquiry_detail", eid=eid))


@app.post("/task/<int:tid>/toggle")
@login_required
def toggle_task(tid):
    with db() as c:
        task = c.execute("SELECT * FROM enquiry_tasks WHERE id=?", (tid,)).fetchone()
        if not task: abort(404)
        c.execute("UPDATE enquiry_tasks SET done=? WHERE id=?", (0 if task["done"] else 1, tid))
    log(task["enquiry_id"], "task_updated", task["title"])
    return redirect(url_for("enquiry_detail", eid=task["enquiry_id"]))


@app.post("/enquiry/<int:eid>/note")
@login_required
def add_internal_note(eid):
    note = request.form.get("note", "").strip()[:3000]
    with db() as c:
        if not c.execute("SELECT 1 FROM enquiries WHERE id=?", (eid,)).fetchone(): abort(404)
        if note:
            c.execute("INSERT INTO internal_notes(enquiry_id,note,created_at) VALUES(?,?,?)", (eid, note, now()))
    log(eid, "internal_note_added", "Internal team note")
    return redirect(url_for("enquiry_detail", eid=eid))


@app.post("/enquiry/<int:eid>/manage")
@login_required
def manage_enquiry(eid):
    priority = request.form.get("priority", "normal")
    assigned = request.form.get("assigned_to", "").strip()[:120]
    follow_up = request.form.get("follow_up_at", "").strip()[:10]
    if priority not in ("low", "normal", "high", "urgent"): abort(400)
    if follow_up and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", follow_up): abort(400)
    with db() as c:
        cur = c.execute("UPDATE enquiries SET priority=?,assigned_to=?,follow_up_at=? WHERE id=?", (priority, assigned, follow_up, eid))
    if not cur.rowcount: abort(404)
    log(eid, "details_updated", "Priority, assignment and follow-up updated")
    return redirect(url_for("enquiry_detail", eid=eid))


@app.post("/enquiry/<int:eid>/approve")
@login_required
def approve_enquiry(eid):
    with db() as c:
        item = c.execute("SELECT * FROM enquiries WHERE id=?", (eid,)).fetchone()
        if not item: abort(404)
        try:
            next_status = apply_status_action(item["status"], "approve", bool(item["draft"]))
        except ValueError as exc:
            flash(str(exc), "error")
            return redirect(url_for("enquiry_detail", eid=eid))
        c.execute("UPDATE enquiries SET status=? WHERE id=?", (next_status, eid))
    log(eid, "approved", "Reply explicitly approved by a team member")
    flash("Reply approved. It has not been sent.", "success")
    return redirect(url_for("enquiry_detail", eid=eid))


@app.post("/enquiry/<int:eid>/close")
@login_required
def close_enquiry(eid):
    with db() as c:
        item = c.execute("SELECT status FROM enquiries WHERE id=?", (eid,)).fetchone()
        if not item: abort(404)
        next_status = apply_status_action(item["status"], "close")
        c.execute("UPDATE enquiries SET status=? WHERE id=?", (next_status, eid))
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
            cur = c.execute("INSERT INTO enquiries(name,email,subject,message,created_at,category,priority,destination,travel_date,has_missing_info,language) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                            (name, email, subject, message, now(), category, priority, destination, travel_date, 1, language))
            eid = cur.lastrowid
            saved_item = c.execute("SELECT * FROM enquiries WHERE id=?", (eid,)).fetchone()
            brief = build_enquiry_brief(saved_item)
            c.execute("UPDATE enquiries SET has_missing_info=? WHERE id=?", (1 if brief["missing"] else 0, eid))
        log(eid, "received", "Submitted through the enquiry form")
        return render_template("submitted.html")
    return render_template("public_form.html")

@app.get("/enquiry/<int:eid>")
@login_required
def enquiry_detail(eid):
    with db() as c:
        item = c.execute("SELECT * FROM enquiries WHERE id=?", (eid,)).fetchone()
        if not item: abort(404)
        if item["status"] == "new":
            next_status = apply_status_action(item["status"], "start_work")
            c.execute("UPDATE enquiries SET status=? WHERE id=?", (next_status, eid))
            c.execute("INSERT INTO activity(enquiry_id,action,details,created_at) VALUES(?,?,?,?)",
                      (eid, "work_started", "Enquiry opened by a team member", now()))
            item = c.execute("SELECT * FROM enquiries WHERE id=?", (eid,)).fetchone()
        activities = c.execute("SELECT * FROM activity WHERE enquiry_id=? ORDER BY id DESC", (eid,)).fetchall()
        templates = c.execute("SELECT * FROM reply_templates ORDER BY title").fetchall()
        tasks = c.execute("SELECT * FROM enquiry_tasks WHERE enquiry_id=? ORDER BY done,id", (eid,)).fetchall()
        notes = c.execute("SELECT * FROM internal_notes WHERE enquiry_id=? ORDER BY id DESC", (eid,)).fetchall()
    brief = build_enquiry_brief(item)
    return render_template("detail.html", enquiry=item, activities=activities, templates=templates, tasks=tasks, notes=notes, brief=brief)

@app.post("/enquiry/<int:eid>/draft")
@login_required
def generate_draft(eid):
    with db() as c:
        item = c.execute("SELECT * FROM enquiries WHERE id=?", (eid,)).fetchone()
        facts = c.execute("SELECT title,content FROM knowledge ORDER BY id").fetchall()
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
            current = c.execute("SELECT status FROM enquiries WHERE id=?", (eid,)).fetchone()
            if not current: abort(404)
            next_status = apply_status_action(current["status"], "edit_draft")
            c.execute("UPDATE enquiries SET draft=?,status=? WHERE id=?", (draft, next_status, eid))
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
        item = c.execute("SELECT status FROM enquiries WHERE id=?", (eid,)).fetchone()
        if not item: abort(404)
        try:
            next_status = apply_status_action(item["status"], "edit_draft")
        except ValueError as exc:
            flash(str(exc), "error")
            return redirect(url_for("enquiry_detail", eid=eid))
        c.execute("UPDATE enquiries SET draft=?,status=? WHERE id=?", (draft, next_status, eid))
    log(eid, "draft_edited", "Draft edited by a team member. Any previous approval was reset.")
    flash("Draft saved.", "success")
    return redirect(url_for("enquiry_detail", eid=eid))

@app.post("/enquiry/<int:eid>/send")
@login_required
def send_reply(eid):
    with db() as c:
        item = c.execute("SELECT * FROM enquiries WHERE id=?", (eid,)).fetchone()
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
            c.execute("UPDATE enquiries SET status=? WHERE id=?", (apply_status_action(item["status"], "send"), eid))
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
                c.execute("INSERT INTO knowledge(title,content,updated_at) VALUES(?,?,?)", (title, content, now()))
            flash("Knowledge entry added.", "success")
        return redirect(url_for("knowledge_base"))
    with db() as c:
        entries = c.execute("SELECT * FROM knowledge ORDER BY id DESC").fetchall()
    return render_template("knowledge.html", entries=entries)

@app.post("/knowledge/<int:kid>/delete")
@login_required
def delete_knowledge(kid):
    with db() as c:
        c.execute("DELETE FROM knowledge WHERE id=?", (kid,))
    flash("Knowledge entry deleted.", "success")
    return redirect(url_for("knowledge_base"))


@app.get("/customers")
@login_required
def customers():
    with db() as c:
        people = c.execute("SELECT email, MAX(name) AS name, COUNT(*) AS enquiries, MAX(created_at) AS last_seen, MAX(id) AS latest_id, SUM(CASE WHEN status NOT IN ('sent','closed') THEN 1 ELSE 0 END) AS open_items FROM enquiries GROUP BY lower(email) ORDER BY last_seen DESC").fetchall()
    return render_template("customers.html", customers=people)


@app.get("/customer/<path:email>")
@login_required
def customer_detail(email):
    with db() as c:
        enquiries = c.execute("SELECT * FROM enquiries WHERE lower(email)=lower(?) ORDER BY id DESC", (email,)).fetchall()
        activities = c.execute("SELECT activity.*, enquiries.name AS customer_name, enquiries.subject AS enquiry_subject FROM activity JOIN enquiries ON enquiries.id=activity.enquiry_id WHERE lower(enquiries.email)=lower(?) ORDER BY activity.id DESC", (email,)).fetchall()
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
                c.execute("INSERT INTO reply_templates(title,subject,body,created_at) VALUES(?,?,?,?)",(title[:120],subject[:200],body[:5000],now()))
            flash("Reply template saved.","success")
        else:
            flash("A template name and reply body are required.","error")
        return redirect(url_for("reply_templates"))
    with db() as c:
        templates=c.execute("SELECT * FROM reply_templates ORDER BY id DESC").fetchall()
    return render_template("templates.html",templates=templates)

@app.post("/templates/<int:tid>/delete")
@login_required
def delete_reply_template(tid):
    with db() as c:
        c.execute("DELETE FROM reply_templates WHERE id=?",(tid,))
    flash("Reply template deleted.","success")
    return redirect(url_for("reply_templates"))

@app.get("/analytics")
@login_required
def analytics():
    with db() as c:
        total=c.execute("SELECT COUNT(*) FROM enquiries").fetchone()[0]
        counts={st:c.execute("SELECT COUNT(*) FROM enquiries WHERE status=?",(st,)).fetchone()[0] for st in ("new","in_progress","approved","sent","closed")}
        daily=c.execute("SELECT substr(created_at,1,10) AS day, COUNT(*) AS total FROM enquiries GROUP BY day ORDER BY day DESC LIMIT 7").fetchall()
        knowledge_count=c.execute("SELECT COUNT(*) FROM knowledge").fetchone()[0]
        customer_count=c.execute("SELECT COUNT(DISTINCT lower(email)) FROM enquiries").fetchone()[0]
        priority_counts={p:c.execute("SELECT COUNT(*) FROM enquiries WHERE priority=?",(p,)).fetchone()[0] for p in ("urgent","high","normal","low")}
        category_counts=c.execute("SELECT category,COUNT(*) AS total FROM enquiries GROUP BY category ORDER BY total DESC").fetchall()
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
      ("Team accounts",False,"This build is a single-admin workspace; employee roles and tenant isolation are not implemented."),
      ("Backups",False,"No automated off-site backup destination is configured."),
      ("Enquiry Brief",True,"Rule-based extraction is available without an AI API key; verify every extracted detail."),
      ("Dashboard follow-up alerts",True,"Due and overdue follow-ups appear in the dashboard; external email or push notifications are not configured.")
    ]
    return render_template("settings.html",checks=checks)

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
