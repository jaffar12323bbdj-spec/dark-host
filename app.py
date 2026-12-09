import os
import re
import io
import hmac
import secrets
import sqlite3
import zipfile
from pathlib import Path, PurePosixPath
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for, session,
    flash, abort, send_from_directory, make_response
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
STORAGE_DIR = BASE_DIR / "storage"
SITES_DIR = STORAGE_DIR / "sites"
DB_PATH = STORAGE_DIR / "darkhost.db"

STORAGE_DIR.mkdir(exist_ok=True)
SITES_DIR.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "")
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024  # 25 MB upload limit
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "0") == "1"

if not app.config["SECRET_KEY"]:
    # For local development only. Set a long random SECRET_KEY in production.
    app.config["SECRET_KEY"] = secrets.token_hex(32)
    print("WARNING: Using a temporary SECRET_KEY. Set SECRET_KEY in production.")

MAX_EXTRACTED_BYTES = 50 * 1024 * 1024
MAX_FILES = 500
ALLOWED_ARCHIVE_EXTENSIONS = {".zip"}


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS sites (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                slug TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)


init_db()


def csrf_token():
    token = session.get("_csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf"] = token
    return token


@app.context_processor
def inject_csrf():
    return {"csrf_token": csrf_token}


@app.before_request
def protect_post_requests():
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        expected = session.get("_csrf", "")
        if not sent or not expected or not hmac.compare_digest(sent, expected):
            abort(400, description="Invalid or expired form token. Refresh and try again.")


def current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None
    with db() as conn:
        return conn.execute(
            "SELECT id, username, email FROM users WHERE id = ?", (user_id,)
        ).fetchone()


@app.context_processor
def inject_user():
    return {"current_user": current_user()}


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not current_user():
            flash("Please log in first.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def valid_email(value):
    return bool(re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value))


def make_slug(name):
    base = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")
    base = re.sub(r"-+", "-", base)[:35].strip("-")
    if not base:
        base = "my-site"
    slug = base
    counter = 2
    with db() as conn:
        while conn.execute("SELECT 1 FROM sites WHERE slug = ?", (slug,)).fetchone():
            slug = f"{base}-{counter}"
            counter += 1
    return slug


def safe_extract_zip(file_storage, destination):
    """Extract a ZIP safely, rejecting traversal, symlinks, huge archives and odd paths."""
    raw = file_storage.read()
    if len(raw) > 25 * 1024 * 1024:
        raise ValueError("ZIP file is larger than 25 MB.")

    try:
        archive = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile:
        raise ValueError("That file is not a valid ZIP archive.")

    infos = archive.infolist()
    if not infos or len(infos) > MAX_FILES:
        raise ValueError(f"The ZIP must contain between 1 and {MAX_FILES} files.")

    total_size = sum(info.file_size for info in infos)
    if total_size > MAX_EXTRACTED_BYTES:
        raise ValueError("The uncompressed website is larger than 50 MB.")

    destination_resolved = destination.resolve()
    found_index = False

    for info in infos:
        raw_name = info.filename.replace("\\", "/")
        path = PurePosixPath(raw_name)

        if path.is_absolute() or not path.parts or any(part in ("..", "") for part in path.parts):
            raise ValueError("The ZIP contains an unsafe file path.")

        # Reject Unix symlinks.
        mode = (info.external_attr >> 16) & 0xFFFF
        if (mode & 0o170000) == 0o120000:
            raise ValueError("The ZIP contains a symbolic link, which is not allowed.")

        target = (destination_resolved / Path(*path.parts)).resolve()
        if target != destination_resolved and destination_resolved not in target.parents:
            raise ValueError("The ZIP contains an unsafe file path.")

        if info.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue

        if path.as_posix() == "index.html":
            found_index = True

        target.parent.mkdir(parents=True, exist_ok=True)
        with archive.open(info) as source, open(target, "wb") as output:
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                output.write(chunk)

    if not found_index:
        raise ValueError("Your ZIP must contain index.html at its top level.")


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not re.fullmatch(r"[A-Za-z0-9_-]{3,24}", username):
            flash("Username must be 3–24 characters: letters, numbers, _ or -.", "error")
        elif not valid_email(email):
            flash("Enter a valid email address.", "error")
        elif len(password) < 10:
            flash("Password must be at least 10 characters.", "error")
        else:
            try:
                with db() as conn:
                    conn.execute(
                        "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                        (username, email, generate_password_hash(password))
                    )
                flash("Account created. You can now log in.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That username or email is already registered.", "error")

    return render_template("auth.html", mode="register")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        with db() as conn:
            user = conn.execute(
                "SELECT id, password_hash FROM users WHERE email = ?", (email,)
            ).fetchone()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            csrf_token()
            return redirect(url_for("dashboard"))

        flash("Email or password is incorrect.", "error")

    return render_template("auth.html", mode="login")


@app.post("/logout")
@login_required
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))


@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    with db() as conn:
        sites = conn.execute(
            "SELECT id, name, slug, created_at FROM sites WHERE user_id = ? ORDER BY id DESC",
            (user["id"],)
        ).fetchall()
    return render_template("dashboard.html", sites=sites)


@app.route("/deploy", methods=["GET", "POST"])
@login_required
def deploy():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        archive = request.files.get("website_zip")

        if not name or len(name) > 50:
            flash("Enter a project name up to 50 characters.", "error")
            return redirect(url_for("deploy"))

        if not archive or not archive.filename:
            flash("Choose a ZIP file first.", "error")
            return redirect(url_for("deploy"))

        if Path(secure_filename(archive.filename)).suffix.lower() not in ALLOWED_ARCHIVE_EXTENSIONS:
            flash("Please upload a .zip file.", "error")
            return redirect(url_for("deploy"))

        slug = make_slug(name)
        destination = SITES_DIR / slug
        destination.mkdir(parents=True, exist_ok=False)

        try:
            safe_extract_zip(archive, destination)
            with db() as conn:
                conn.execute(
                    "INSERT INTO sites (user_id, name, slug) VALUES (?, ?, ?)",
                    (current_user()["id"], name, slug)
                )
            flash("Your website has been published!", "success")
            return redirect(url_for("dashboard"))
        except Exception as exc:
            import shutil
            shutil.rmtree(destination, ignore_errors=True)
            flash(str(exc), "error")
            return redirect(url_for("deploy"))

    return render_template("deploy.html")


@app.post("/sites/<int:site_id>/delete")
@login_required
def delete_site(site_id):
    user = current_user()
    with db() as conn:
        site = conn.execute(
            "SELECT id, slug FROM sites WHERE id = ? AND user_id = ?",
            (site_id, user["id"])
        ).fetchone()
        if not site:
            abort(404)
        conn.execute("DELETE FROM sites WHERE id = ?", (site_id,))

    import shutil
    shutil.rmtree(SITES_DIR / site["slug"], ignore_errors=True)
    flash("Website deleted.", "success")
    return redirect(url_for("dashboard"))


@app.route("/sites/<slug>/", defaults={"filename": "index.html"})
@app.route("/sites/<slug>/<path:filename>")
def published_site(slug, filename):
    # Only published slugs are served; the route never accepts arbitrary filesystem paths.
    with db() as conn:
        site = conn.execute("SELECT id FROM sites WHERE slug = ?", (slug,)).fetchone()
    if not site:
        abort(404)

    response = make_response(send_from_directory(SITES_DIR / slug, filename))
    # Sandbox user-uploaded HTML so it cannot access the hosting dashboard's origin.
    response.headers["Content-Security-Policy"] = "sandbox allow-scripts allow-forms; default-src 'self' data: blob: https:; img-src 'self' data: https:; style-src 'self' 'unsafe-inline' https:; script-src 'self' 'unsafe-inline' https:; connect-src 'none';"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.errorhandler(400)
def bad_request(error):
    return render_template("error.html", code=400, message=getattr(error, "description", "Bad request.")), 400


@app.errorhandler(404)
def not_found(error):
    return render_template("error.html", code=404, message="The page or website could not be found."), 404


@app.errorhandler(413)
def too_large(error):
    return render_template("error.html", code=413, message="Upload too large. Maximum upload size is 25 MB."), 413


if __name__ == "__main__":
    # Local development only. Use a production WSGI server when deploying publicly.
    app.run(host="127.0.0.1", port=5000, debug=False)
