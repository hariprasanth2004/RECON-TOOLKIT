import os, json, re
from datetime import datetime
from functools import wraps
from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, send_file, jsonify
)
from passlib.hash import bcrypt
from dotenv import load_dotenv
from utils.db import get_db, init_db
from utils.mailer import send_otp_email
from spiderfoot_client import start_scan, get_scan_results  # SpiderFoot API client

# Load environment variables
load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("APP_SECRET", "dev-secret-key")

# -------------------
# Helpers
# -------------------
def login_required(f):
    @wraps(f)
    def wrap(*a, **kw):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*a, **kw)
    return wrap


def safe_json_loads(s, default=None):
    try:
        return json.loads(s) if s else default
    except Exception:
        return default


# -------------------
# Routes
# -------------------
@app.route("/")
def index():
    return redirect(url_for("dashboard" if "user_id" in session else "login"))


# ---------- Auth ----------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        cnx = get_db()
        cur = cnx.cursor(dictionary=True)
        cur.execute("SELECT id, email, password_hash FROM users WHERE email=%s", (email,))
        row = cur.fetchone()
        cur.close()

        if row and bcrypt.verify(password, row["password_hash"]):
            session["user_id"] = row["id"]
            session["email"] = row["email"]
            flash("Welcome back!", "success")
            return redirect(url_for("dashboard"))

        flash("Invalid email or password.", "danger")
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not re.match(r"[^@]+@[^@]+\.[^@]+", email):
            flash("Enter a valid email.", "warning")
            return render_template("register.html")

        if len(password) < 8:
            flash("Password must be at least 8 characters.", "warning")
            return render_template("register.html")

        cnx = get_db()
        cur = cnx.cursor()
        cur.execute("SELECT id FROM users WHERE email=%s", (email,))
        if cur.fetchone():
            cur.close()
            flash("Email already registered.", "warning")
            return render_template("register.html")

        cur.execute(
            "INSERT INTO users(email, password_hash, created_at) VALUES(%s, %s, NOW())",
            (email, bcrypt.hash(password)),
        )
        cnx.commit()
        cur.close()
        flash("Registration successful. Please login.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("Logged out.", "info")
    return redirect(url_for("login"))


# ---------- Forgot Password ----------
@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        if not email:
            flash("Please enter your email.", "warning")
            return render_template("forgot.html")

        cnx = get_db()
        cur = cnx.cursor(dictionary=True)
        cur.execute("SELECT id FROM users WHERE email=%s", (email,))
        user = cur.fetchone()
        cur.close()

        if not user:
            flash("Email not found.", "danger")
            return render_template("forgot.html")

        # Generate OTP (6-digit hex)
        otp = os.urandom(3).hex()
        session["reset_otp"] = otp
        session["reset_email"] = email
        try:
            send_otp_email(email, otp)
            flash("An OTP has been sent to your email.", "info")
        except Exception as e:
            flash(f"Could not send OTP: {e}", "danger")

        return redirect(url_for("forgot_verify"))

    return render_template("forgot.html")


@app.route("/forgot/verify", methods=["GET", "POST"])
def forgot_verify():
    if request.method == "POST":
        otp = request.form.get("otp", "").strip()
        new_password = request.form.get("password", "")

        if otp != session.get("reset_otp"):
            flash("Invalid OTP.", "danger")
            return render_template("forgot_verify.html")

        if len(new_password) < 8:
            flash("Password must be at least 8 characters.", "warning")
            return render_template("forgot_verify.html")

        # Update DB password
        cnx = get_db()
        cur = cnx.cursor()
        cur.execute(
            "UPDATE users SET password_hash=%s WHERE email=%s",
            (bcrypt.hash(new_password), session.get("reset_email")),
        )
        cnx.commit()
        cur.close()

        # Clear reset session
        session.pop("reset_otp", None)
        session.pop("reset_email", None)

        flash("Password reset successful. Please login.", "success")
        return redirect(url_for("login"))

    return render_template("forgot_verify.html")


# ---------- Dashboard ----------
@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")


# ---------- Run Scan ----------
@app.route("/scan", methods=["POST"])
@login_required
def scan():
    target = request.form.get("target", "").strip()
    engine = request.form.get("engine", "local")
    results = {}

    cnx = get_db()
    cur = cnx.cursor()

    if engine == "spiderfoot":
        try:
            sf_scan = start_scan(target)
            sf_scan_id = sf_scan.get("scan_id")

            cur.execute(
                "INSERT INTO scans(user_id, target, options, created_at) VALUES(%s, %s, %s, NOW())",
                (session["user_id"], target, json.dumps({"engine": "spiderfoot", "sf_scan_id": sf_scan_id})),
            )
            scan_id = cur.lastrowid
            cnx.commit()
            cur.close()

            export_dir = os.path.join(os.path.dirname(__file__), "exports")
            os.makedirs(export_dir, exist_ok=True)
            with open(os.path.join(export_dir, f"scan-{scan_id}.json"), "w", encoding="utf-8") as f:
                json.dump({"scan": {"id": scan_id, "target": target}, "results": {}}, f, indent=2)

            # ✅ Save also to fixed path
            fixed_path = r"C:\Users\Admin\Downloads\recon_output.json"
            with open(fixed_path, "w", encoding="utf-8") as f:
                json.dump({"scan": {"id": scan_id, "target": target}, "results": {}}, f, indent=2)

            flash("SpiderFoot scan started successfully.", "success")
            return redirect(url_for("view_results", scan_id=scan_id))
        except Exception as e:
            flash(f"SpiderFoot error: {e}", "danger")
            return redirect(url_for("dashboard"))

    # Local recon engine
    flags = {k: request.form.get(k) == "on"
             for k in ["subdomains", "whois", "shodan", "crtsh", "profile", "s3", "phishing"]}

    from recon.subdomains import find_subdomains
    from recon.whois_lookup import run_whois
    from recon.shodan_scan import shodan_scan_host
    from recon.crtsh import fetch_crtsh_subdomains
    from recon.tech_profile import build_target_profile
    from recon.s3_finder import find_public_s3_buckets
    from recon.phishing import find_phishing_vectors

    try:
        if flags["subdomains"]:
            results["subdomains"] = find_subdomains(target)
        if flags["crtsh"]:
            results["crtsh"] = fetch_crtsh_subdomains(target)
        if flags["whois"]:
            results["whois"] = run_whois(target)
        if flags["shodan"]:
            results["shodan"] = shodan_scan_host(target)
        if flags["profile"]:
            results["profile"] = build_target_profile(target, results)
        if flags["s3"]:
            results["s3"] = find_public_s3_buckets(target, results)
        if flags["phishing"]:
            results["phishing"] = find_phishing_vectors(target, results)
    except Exception as e:
        flash(f"Scan error: {e}", "danger")

    cur.execute(
        "INSERT INTO scans(user_id, target, options, created_at) VALUES(%s, %s, %s, NOW())",
        (session["user_id"], target, json.dumps(flags)),
    )
    scan_id = cur.lastrowid

    for k, v in results.items():
        cur.execute(
            "INSERT INTO results(scan_id, type, json_data, created_at) VALUES(%s, %s, %s, NOW())",
            (scan_id, k, json.dumps(v, default=str)),
        )
    cnx.commit()
    cur.close()

    export_dir = os.path.join(os.path.dirname(__file__), "exports")
    os.makedirs(export_dir, exist_ok=True)
    data_to_save = {"scan": {"id": scan_id, "target": target, "options": flags},
                   "results": results}

    # Save per-scan export
    with open(os.path.join(export_dir, f"scan-{scan_id}.json"), "w", encoding="utf-8") as f:
        json.dump(data_to_save, f, indent=2, default=str)

    # ✅ Save also to fixed path
    fixed_path = r"C:\Users\Admin\Downloads\recon_output.json"
    with open(fixed_path, "w", encoding="utf-8") as f:
        json.dump(data_to_save, f, indent=2, default=str)

    return redirect(url_for("view_results", scan_id=scan_id))


# ---------- View Results ----------
@app.route("/results/<int:scan_id>")
@login_required
def view_results(scan_id):
    cnx = get_db()
    cur = cnx.cursor(dictionary=True)

    cur.execute("SELECT * FROM scans WHERE id=%s AND user_id=%s", (scan_id, session["user_id"]))
    scan = cur.fetchone()

    if not scan:
        cur.close()
        flash("Scan not found.", "warning")
        return redirect(url_for("dashboard"))

    cur.execute("SELECT type, json_data FROM results WHERE scan_id=%s", (scan_id,))
    rows = cur.fetchall()
    cur.close()

    options = safe_json_loads(scan.get("options"), {})
    results = {}

    if options.get("engine") == "spiderfoot":
        try:
            results["spiderfoot"] = get_scan_results(options.get("sf_scan_id")) or {}
        except Exception as e:
            flash(f"SpiderFoot results error: {e}", "warning")
            results["spiderfoot"] = {}

        export_dir = os.path.join(os.path.dirname(__file__), "exports")
        os.makedirs(export_dir, exist_ok=True)
        with open(os.path.join(export_dir, f"scan-{scan['id']}.json"), "w", encoding="utf-8") as f:
            json.dump({"scan": {"id": scan["id"], "target": scan["target"], "options": options},
                       "results": results}, f, indent=2, default=str)
    else:
        for r in rows:
            results[r["type"]] = safe_json_loads(r.get("json_data"))

    date_str = None
    if scan.get("created_at"):
        if isinstance(scan["created_at"], datetime):
            date_str = scan["created_at"].strftime("%Y-%m-%d %H:%M:%S")
        else:
            date_str = str(scan["created_at"])

    return render_template(
        "results.html",
        scan=scan,
        results=results,
        options=options,
        date=date_str
    )


# ---------- Download ----------
@app.route("/download/<int:scan_id>.json")
@login_required
def download(scan_id):
    export_file = os.path.join(os.path.dirname(__file__), "exports", f"scan-{scan_id}.json")
    if not os.path.exists(export_file):
        flash("Export not found.", "warning")
        return redirect(url_for("dashboard"))
    return send_file(
        export_file,
        as_attachment=True,
        download_name=f"scan-{scan_id}.json",
        mimetype="application/json"
    )

@app.route("/otp-login")
def otp_login():
    return render_template("otp_login.html")   # create otp_login.html template

# ---------- API ----------
@app.route("/api/scans/<int:scan_id>")
@login_required
def api_scan(scan_id):
    cnx = get_db()
    cur = cnx.cursor(dictionary=True)
    cur.execute(
        "SELECT id, target, options, created_at FROM scans WHERE id=%s AND user_id=%s",
        (scan_id, session["user_id"])
    )
    head = cur.fetchone()

    if not head:
        cur.close()
        return jsonify({"error": "scan not found"}), 404

    cur.execute("SELECT type, json_data, created_at FROM results WHERE scan_id=%s", (scan_id,))
    rows = cur.fetchall()
    cur.close()

    options = safe_json_loads(head.get("options"), {})

    if options.get("engine") == "spiderfoot":
        try:
            spider_results = get_scan_results(options.get("sf_scan_id"))
        except Exception as e:
            spider_results = {"error": f"SpiderFoot fetch failed: {e}"}
        return jsonify({"scan": head, "results": spider_results})

    payload = {
        "scan": {
            "id": head["id"],
            "target": head["target"],
            "options": options,
            "created_at": head["created_at"].isoformat() if isinstance(head["created_at"], datetime) else str(head["created_at"]),
        },
        "results": [
            {
                "type": r["type"],
                "data": safe_json_loads(r.get("json_data")),
                "created_at": r["created_at"].isoformat() if isinstance(r["created_at"], datetime) else str(r["created_at"])
            }
            for r in rows
        ],
    }
    return jsonify(payload)


# -------------------
# Run App
# -------------------
if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", 5000)), debug=True)
