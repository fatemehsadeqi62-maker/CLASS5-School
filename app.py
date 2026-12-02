
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, abort, send_from_directory
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
from pathlib import Path
import sqlite3
import secrets
import uuid
import os

# =========================
# PATHS AND CONFIGURATION
# =========================

BASE_DIR = Path(__file__).resolve().parent

DATA_DIR = Path(
    os.environ.get("CLASS5_DATA_DIR", str(BASE_DIR))
)
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = DATA_DIR / "database.db"

UPLOAD_DIR = DATA_DIR / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get("CLASS5_SECRET_KEY")

if not app.config["SECRET_KEY"]:
    if os.environ.get("RENDER") or os.environ.get("RAILWAY_ENVIRONMENT"):
        raise RuntimeError(
            "CLASS5_SECRET_KEY must be configured in hosting environment."
        )
    app.config["SECRET_KEY"] = secrets.token_hex(32)

app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config["UPLOAD_FOLDER"] = str(UPLOAD_DIR)

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "gif"}

# =========================
# USER ROLES
# =========================

ROLES = {
    "teacher": {
        "title": "معلم",
        "category": None,
        "path": "school-control-7x9k2"
    },
    "nazmi": {
        "title": "مسئول نظمی",
        "category": "نظمی",
        "path": "discipline-panel-4m8p"
    },
    "amoozeshi": {
        "title": "مسئول آموزشی",
        "category": "آموزشی",
        "path": "education-panel-6q3w"
    },
    "farhangi": {
        "title": "مسئول فرهنگی",
        "category": "فرهنگی",
        "path": "culture-panel-9n5t"
    }
}

# رمزهای اولیه فقط برای ساخت اولین حساب‌ها هستند.
# بعد از ورود، معلم باید رمزها را از پنل تغییر دهد.
DEFAULT_PASSWORDS = {
    "teacher": "Teacher-1234",
    "nazmi": "Nazmi-1234",
    "amoozeshi": "Amoozeshi-1234",
    "farhangi": "Farhangi-1234"
}

# =========================
# DATABASE
# =========================

def db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


def init_db():
    with db() as conn:
        conn.execute("PRAGMA journal_mode = WAL")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS notices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                body TEXT NOT NULL,
                category TEXT NOT NULL,
                prize TEXT DEFAULT '',
                image TEXT DEFAULT '',
                created_at TEXT NOT NULL
                    DEFAULT (datetime('now','localtime')),
                created_by TEXT NOT NULL
            )
        """)

        for role, password in DEFAULT_PASSWORDS.items():
            conn.execute("""
                INSERT OR IGNORE INTO users
                (username, password_hash, role)
                VALUES (?, ?, ?)
            """, (
                role,
                generate_password_hash(password),
                role
            ))


init_db()

# =========================
# SECURITY AND CSRF
# =========================

def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(24)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        expected = session.get("_csrf", "")

        if (
            not sent
            or not expected
            or not secrets.compare_digest(sent, expected)
        ):
            abort(
                400,
                "درخواست معتبر نیست. صفحه را تازه‌سازی کنید."
            )


def current_role():
    return session.get("role")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_role():
            flash("ابتدا وارد پنل شوید.", "warning")
            return redirect(url_for("home"))
        return view(*args, **kwargs)
    return wrapped


def role_required(*allowed):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if current_role() not in allowed:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


def can_manage_category(category):
    role = current_role()

    return (
        role == "teacher"
        or (
            role in ROLES
            and ROLES[role]["category"] == category
        )
    )


# =========================
# NOTICE FUNCTIONS
# =========================

def get_notices(category=None):
    with db() as conn:
        if category:
            rows = conn.execute(
                """
                SELECT * FROM notices
                WHERE category=?
                ORDER BY id DESC
                """,
                (category,)
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM notices ORDER BY id DESC"
            ).fetchall()

    return rows


# =========================
# HOME PAGE
# =========================

@app.route("/")
def home():
    return render_template(
        "index.html",
        notices=get_notices(),
        roles=ROLES
    )


# =========================
# LOGIN PAGES
# =========================

@app.route("/<panel>")
def panel_login(panel):

    role = next(
        (
            key
            for key, info in ROLES.items()
            if info["path"] == panel
        ),
        None
    )

    if role is None:
        abort(404)

    if current_role() == role:
        return redirect(url_for("dashboard"))

    return render_template(
        "login.html",
        role=role,
        role_info=ROLES[role]
    )


@app.route("/login/<role>", methods=["POST"])
def login(role):

    if role not in ROLES:
        abort(404)

    username = role
    password = request.form.get("password", "")

    with db() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE username=?",
            (username,)
        ).fetchone()

    if user and check_password_hash(
        user["password_hash"],
        password
    ):
        session.clear()
        session["role"] = role
        session["username"] = username

        flash("با موفقیت وارد شدید.", "success")

        return redirect(url_for("dashboard"))

    flash("رمز ورود درست نیست.", "danger")

    return redirect(
        url_for(
            "panel_login",
            panel=ROLES[role]["path"]
        )
    )


# =========================
# LOGOUT
# =========================

@app.route("/logout", methods=["POST"])
@login_required
def logout():

    session.clear()

    flash("از حساب خارج شدید.", "success")

    return redirect(url_for("home"))


# =========================
# DASHBOARD
# =========================

@app.route("/dashboard")
@login_required
def dashboard():

    role = current_role()

    if role not in ROLES:
        session.clear()
        return redirect(url_for("home"))

    allowed_category = ROLES[role]["category"]

    notices = (
        get_notices(allowed_category)
        if allowed_category
        else get_notices()
    )

    return render_template(
        "dashboard.html",
        role=role,
        role_info=ROLES[role],
        notices=notices,
        all_roles=ROLES
    )


# =========================
# ADD NOTICE
# =========================

@app.route("/notice/add", methods=["POST"])
@login_required
def add_notice():

    category = request.form.get("category", "")

    if (
        category not in ("فرهنگی", "نظمی", "آموزشی")
        or not can_manage_category(category)
    ):
        abort(403)

    title = request.form.get("title", "").strip()
    body = request.form.get("body", "").strip()
    prize = request.form.get("prize", "").strip()

    if not title or not body:
        flash(
            "عنوان و متن اطلاعیه الزامی است.",
            "danger"
        )
        return redirect(url_for("dashboard"))

    image_name = ""
    image = request.files.get("image")

    if image and image.filename:

        safe_name = secure_filename(image.filename)

        ext = (
            safe_name.rsplit(".", 1)[-1].lower()
            if "." in safe_name
            else ""
        )

        if ext not in ALLOWED_EXTENSIONS:
            flash(
                "فرمت عکس مجاز نیست.",
                "danger"
            )
            return redirect(url_for("dashboard"))

        image_name = f"{uuid.uuid4().hex}.{ext}"

        image.save(UPLOAD_DIR / image_name)

    with db() as conn:
        conn.execute("""
            INSERT INTO notices
            (title, body, category, prize, image, created_by)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            title,
            body,
            category,
            prize,
            image_name,
            session["username"]
        ))

    flash(
        "اطلاعیه با موفقیت ثبت شد.",
        "success"
    )

    return redirect(url_for("dashboard"))


# =========================
# DELETE NOTICE
# =========================

@app.route("/notice/delete/<int:notice_id>", methods=["POST"])
@login_required
def delete_notice(notice_id):

    with db() as conn:

        notice = conn.execute(
            "SELECT * FROM notices WHERE id=?",
            (notice_id,)
        ).fetchone()

        if not notice:
            abort(404)

        if not can_manage_category(notice["category"]):
            abort(403)

        conn.execute(
            "DELETE FROM notices WHERE id=?",
            (notice_id,)
        )

    if notice["image"]:
        try:
            image_path = UPLOAD_DIR / notice["image"]

            if image_path.exists():
                image_path.unlink()

        except OSError:
            pass

    flash(
        "اطلاعیه حذف شد.",
        "success"
    )

    return redirect(url_for("dashboard"))


# =========================
# CHANGE PASSWORDS
# =========================

@app.route("/settings/password", methods=["POST"])
@role_required("teacher")
def change_passwords():

    changed = 0

    passwords = {}

    for role in ROLES:

        new_password = request.form.get(
            f"password_{role}",
            ""
        ).strip()

        if new_password:

            if len(new_password) < 12:
                flash(
                    "رمز جدید باید حداقل ۱۲ نویسه داشته باشد.",
                    "danger"
                )
                return redirect(url_for("dashboard"))

            passwords[role] = generate_password_hash(
                new_password
            )

    with db() as conn:

        for role, password_hash in passwords.items():

            conn.execute(
                """
                UPDATE users
                SET password_hash=?
                WHERE username=?
                """,
                (password_hash, role)
            )

            changed += 1

    if changed:
        flash(
            "رمزهای انتخاب‌شده تغییر کردند.",
            "success"
        )
    else:
        flash(
            "رمز جدیدی وارد نکردید.",
            "warning"
        )

    return redirect(url_for("dashboard"))


# =========================
# IMAGE FILES
# =========================

@app.route("/uploads/<filename>")
def uploaded_file(filename):

    return send_from_directory(
        app.config["UPLOAD_FOLDER"],
        filename
    )


# =========================
# ERROR PAGES
# =========================

@app.errorhandler(403)
def forbidden(error):

    return render_template(
        "error.html",
        code=403,
        message="اجازه دسترسی به این بخش را ندارید."
    ), 403


@app.errorhandler(404)
def not_found(error):

    return render_template(
        "error.html",
        code=404,
        message="صفحه موردنظر پیدا نشد."
    ), 404


@app.errorhandler(400)
def bad_request(error):

    return render_template(
        "error.html",
        code=400,
        message=getattr(
            error,
            "description",
            "درخواست نامعتبر است."
        )
    ), 400


@app.errorhandler(413)
def too_large(error):

    return render_template(
        "error.html",
        code=413,
        message="حجم فایل بیشتر از حد مجاز است."
    ), 413


# =========================
# RUN SERVER
# =========================

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 8002)),
        debug=False
    )
