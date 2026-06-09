
import os
import secrets
import datetime
import joblib
import pandas as pd
from flask import (
    Flask, render_template, request, jsonify,
    session, redirect, url_for, flash,
)

from feature_extraction import extract_features, FEATURE_NAMES
from auth import (
    init_db, create_user, verify_user, login_required, current_username,
    current_user_id, save_scan, get_scan_history,
)

# ---------- Setup ----------
app = Flask(__name__)

# this program is made by mustafa muhammed raheem of casterly rock copyright is mine
SECRET_KEY_FILE = os.path.join("data", "secret.key")
os.makedirs(os.path.dirname(SECRET_KEY_FILE), exist_ok=True)
if "SECRET_KEY" in os.environ:
    app.secret_key = os.environ["SECRET_KEY"]
elif os.path.exists(SECRET_KEY_FILE):
    with open(SECRET_KEY_FILE, "r", encoding="utf-8") as f:
        app.secret_key = f.read().strip()
else:
    app.secret_key = secrets.token_hex(32)
    with open(SECRET_KEY_FILE, "w", encoding="utf-8") as f:
        f.write(app.secret_key)

# Load ML model on startup
MODEL_PATH = os.path.join("model", "phishing_model.pkl")
if not os.path.exists(MODEL_PATH):
    raise FileNotFoundError(
        f"Model file not found at {MODEL_PATH}. "
        "Run 'python train_model.py' first to train and save the model."
    )
model = joblib.load(MODEL_PATH)
print(f"[OK] Loaded model from {MODEL_PATH}")

# Initialise the user database (creates data/users.db on first run)
init_db()
print("[OK] User database ready")


# ---------- Template context (available in every template) ----------
@app.context_processor
def inject_user():
    """Make 'username' available in every template without passing it manually."""
    return {"username": current_username()}


# ---------- Prediction logic ----------
def predict_url(url: str) -> dict:
    """Run a URL through the ML model and return a result dict."""
    features = extract_features(url)
    X = pd.DataFrame([features], columns=FEATURE_NAMES)

    prediction = int(model.predict(X)[0])
    proba = model.predict_proba(X)[0]
    phishing_prob = float(proba[1])
    confidence = float(proba[prediction])

    return {
        "url": url,
        "label": "phishing" if prediction == 1 else "legitimate",
        "is_phishing": bool(prediction == 1),
        "confidence": round(confidence, 4),
        "phishing_probability": round(phishing_prob, 4),
        "features": features,
    }


# ---------- Auth routes ----------
@app.route("/signup", methods=["GET", "POST"])
def signup():
    """Create a new account."""
    if "user_id" in session:
        return redirect(url_for("scan"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        if password != confirm:
            flash("Passwords do not match.", "error")
            return render_template("signup.html", username=username)

        ok, message = create_user(username, password)
        if not ok:
            flash(message, "error")
            return render_template("signup.html", username=username)

        flash("Account created. You can log in now.", "success")
        return redirect(url_for("login"))

    return render_template("signup.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    """Log in to an existing account."""
    if "user_id" in session:
        return redirect(url_for("scan"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = verify_user(username, password)
        if user is None:
            flash("Invalid username or password.", "error")
            return render_template("login.html", username=username)

        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        return redirect(url_for("scan"))

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    """Log out and return to the login page."""
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


# ---------- Public pages ----------
@app.route("/", methods=["GET"])
def home():
    """Public landing page."""
    return render_template("home.html")


# ---------- Protected app routes ----------
@app.route("/scan", methods=["GET"])
@login_required
def scan():
    return render_template("index.html")


@app.route("/predict", methods=["POST"])
@login_required
def predict():
    wants_json = request.is_json or request.headers.get(
        "Accept", ""
    ).startswith("application/json")

    if request.is_json:
        url = (request.get_json() or {}).get("url", "").strip()
    else:
        url = request.form.get("url", "").strip()

    if not url:
        error = "Please enter a URL."
        if wants_json:
            return jsonify({"error": error}), 400
        return render_template("index.html", error=error)

    try:
        result = predict_url(url)
        # Save scan result to database
        user_id = current_user_id()
        if user_id:
            save_scan(
                user_id=user_id,
                url=result["url"],
                label=result["label"],
                is_phishing=result["is_phishing"],
                confidence=result["confidence"],
                phishing_probability=result["phishing_probability"],
                features=result["features"]
            )
    except Exception as e:  # noqa: BLE001
        error = f"Could not analyze that URL: {e}"
        if wants_json:
            return jsonify({"error": error}), 500
        return render_template("index.html", error=error, submitted_url=url)

    if wants_json:
        return jsonify(result)

    return render_template(
        "index.html", result=result, submitted_url=url
    )


@app.route("/faq", methods=["GET"])
def faq():
    return render_template("faq.html")


@app.route("/contact", methods=["GET"])
def contact():
    return render_template(
        "contact.html",
        contact_email="phishing@gmail.com",
        contact_phone="07700000000",
    )


@app.route("/reports", methods=["GET"])
@login_required
def reports():
    user_id = current_user_id()
    history = get_scan_history(user_id) if user_id else []
    return render_template("reports.html", history=history)


def _parse_scan_datetime(scanned_at: str | None) -> datetime.datetime | None:
    """Parse scan timestamps from SQLite or ISO strings."""
    if not scanned_at:
        return None
    text = scanned_at.strip().replace("Z", "+00:00")
    try:
        return datetime.datetime.fromisoformat(text)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            return datetime.datetime.strptime(scanned_at[:26], fmt)
        except ValueError:
            continue
    return None


@app.route("/dashboard", methods=["GET"])
@login_required
def dashboard():
    user_id = current_user_id()
    history = get_scan_history(user_id) if user_id else []
    now = datetime.datetime.now()
    use_demo = len(history) == 0

    total_scans = len(history)
    phishing_count = sum(1 for h in history if h["is_phishing"])
    legitimate_count = total_scans - phishing_count

    week_ago = now - datetime.timedelta(days=7)
    weekly_scans = 0
    for h in history:
        dt = _parse_scan_datetime(h.get("scanned_at"))
        if dt and dt.replace(tzinfo=None) >= week_ago:
            weekly_scans += 1

    stats = {
        "total_scans": total_scans,
        "phishing_count": phishing_count,
        "legitimate_count": legitimate_count,
        "weekly_scans": weekly_scans,
    }

    daily_scans: dict[str, int] = {}
    daily_phishing: dict[str, int] = {}
    daily_safe: dict[str, int] = {}
    for i in range(6, -1, -1):
        date_key = (now - datetime.timedelta(days=i)).strftime("%Y-%m-%d")
        daily_scans[date_key] = 0
        daily_phishing[date_key] = 0
        daily_safe[date_key] = 0

    for scan in history:
        if not scan.get("scanned_at"):
            continue
        scan_date = scan["scanned_at"][:10]
        if scan_date in daily_scans:
            daily_scans[scan_date] += 1
            if scan["is_phishing"]:
                daily_phishing[scan_date] += 1
            else:
                daily_safe[scan_date] += 1

    if use_demo:
        sample_totals = [2, 4, 1, 3, 5, 2, 4]
        sample_phish = [1, 2, 0, 2, 3, 1, 2]
        for i, date_key in enumerate(daily_scans.keys()):
            daily_scans[date_key] = sample_totals[i]
            daily_phishing[date_key] = sample_phish[i]
            daily_safe[date_key] = sample_totals[i] - sample_phish[i]

    chart_labels = []
    for date_key in daily_scans:
        dt = datetime.datetime.strptime(date_key, "%Y-%m-%d")
        chart_labels.append(dt.strftime("%a %d"))

    chart_data = {
        "labels": chart_labels,
        "totals": list(daily_scans.values()),
        "phishing": list(daily_phishing.values()),
        "legitimate": list(daily_safe.values()),
    }

    scan_dates: set[str] = set()
    for scan in history:
        if scan.get("scanned_at"):
            scan_dates.add(scan["scanned_at"][:10])

    if use_demo:
        for i in range(7):
            scan_dates.add((now - datetime.timedelta(days=i)).strftime("%Y-%m-%d"))

    activity_timeline = history[:12] if history else []
    if use_demo:
        activity_timeline = [
            {
                "url": "https://secure-bank-verify.example/login",
                "label": "phishing",
                "is_phishing": True,
                "scanned_at": now.strftime("%Y-%m-%d %H:%M:%S"),
            },
            {
                "url": "https://www.python.org/downloads/",
                "label": "legitimate",
                "is_phishing": False,
                "scanned_at": (now - datetime.timedelta(hours=2)).strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),
            },
            {
                "url": "http://192.168.0.1/account-update",
                "label": "phishing",
                "is_phishing": True,
                "scanned_at": (now - datetime.timedelta(days=1)).strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),
            },
            {
                "url": "https://github.com/explore",
                "label": "legitimate",
                "is_phishing": False,
                "scanned_at": (now - datetime.timedelta(days=2)).strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),
            },
        ]

    return render_template(
        "dashboard.html",
        stats=stats,
        chart_data=chart_data,
        scan_dates=sorted(scan_dates),
        activity_timeline=activity_timeline,
        use_demo=use_demo,
    )


@app.route("/profile", methods=["GET"])
@login_required
def profile():
    user_id = current_user_id()
    history = get_scan_history(user_id) if user_id else []
    
    # Get user creation date from database
    import sqlite3
    user_created_at = None
    try:
        with sqlite3.connect(os.path.join("data", "users.db")) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT created_at FROM users WHERE id = ?", (user_id,)
            ).fetchone()
            if row:
                user_created_at = row["created_at"][:10] if row["created_at"] else None
    except:
        pass
    
    # Calculate user statistics
    user_stats = {
        'total_scans': len(history),
        'phishing_detected': sum(1 for h in history if h['is_phishing']),
        'legitimate': sum(1 for h in history if not h['is_phishing'])
    }
    
    return render_template("profile.html", user_stats=user_stats, user_created_at=user_created_at)


@app.route("/download_report", methods=["GET"])
@login_required
def download_report():
    from reportlab.lib.pagesizes import letter
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
    from reportlab.lib.styles import getSampleStyleSheet
    from io import BytesIO
    import datetime
    
    user_id = current_user_id()
    history = get_scan_history(user_id) if user_id else []
    
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    elements = []
    styles = getSampleStyleSheet()
    
    # Title
    title = Paragraph("PhishingScan - Scan History Report", styles['Title'])
    elements.append(title)
    elements.append(Spacer(1, 12))
    
    # Date
    date = Paragraph(f"Generated on: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles['Normal'])
    elements.append(date)
    elements.append(Spacer(1, 12))
    
    # Summary
    total_scans = len(history)
    phishing_count = sum(1 for h in history if h['is_phishing'])
    legitimate_count = total_scans - phishing_count
    
    summary_text = f"Total Scans: {total_scans} | Phishing: {phishing_count} | Legitimate: {legitimate_count}"
    summary = Paragraph(summary_text, styles['Normal'])
    elements.append(summary)
    elements.append(Spacer(1, 24))
    
    # Table
    if history:
        data = [['#', 'URL', 'Result', 'Confidence', 'Date']]
        for idx, scan in enumerate(history, 1):
            result = "PHISHING" if scan['is_phishing'] else "LEGITIMATE"
            confidence = f"{scan['confidence'] * 100:.1f}%"
            date_str = scan['scanned_at'][:10] if scan['scanned_at'] else 'N/A'
            data.append([idx, scan['url'][:50], result, confidence, date_str])
        
        table = Table(data, colWidths=[30, 250, 80, 80, 80])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
        ]))
        elements.append(table)
    else:
        no_data = Paragraph("No scan history available.", styles['Normal'])
        elements.append(no_data)
    
    doc.build(elements)
    buffer.seek(0)
    
    from flask import send_file
    return send_file(
        buffer,
        as_attachment=True,
        download_name=f"phishscan_report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
        mimetype='application/pdf'
    )


@app.route("/download_scan_pdf/<int:scan_id>", methods=["GET"])
@login_required
def download_scan_pdf(scan_id):
    from reportlab.lib.pagesizes import letter
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
    from reportlab.lib.styles import getSampleStyleSheet
    from io import BytesIO
    import datetime
    
    user_id = current_user_id()
    history = get_scan_history(user_id) if user_id else []
    
    # Find the specific scan
    scan = None
    for s in history:
        if s['id'] == scan_id:
            scan = s
            break
    
    if not scan:
        from flask import abort
        abort(404)
    
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    elements = []
    styles = getSampleStyleSheet()
    
    # Title
    title = Paragraph("PhishScan - Scan Report", styles['Title'])
    elements.append(title)
    elements.append(Spacer(1, 12))
    
    # Date
    date = Paragraph(f"Generated on: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles['Normal'])
    elements.append(date)
    elements.append(Spacer(1, 12))
    
    # Scan Details
    result_text = "PHISHING" if scan['is_phishing'] else "LEGITIMATE"
    result_color = colors.red if scan['is_phishing'] else colors.green
    
    elements.append(Paragraph(f"<b>Result:</b> {result_text}", styles['Normal']))
    elements.append(Spacer(1, 6))
    elements.append(Paragraph(f"<b>URL:</b> {scan['url']}", styles['Normal']))
    elements.append(Spacer(1, 6))
    elements.append(Paragraph(f"<b>Confidence:</b> {scan['confidence'] * 100:.1f}%", styles['Normal']))
    elements.append(Spacer(1, 6))
    elements.append(Paragraph(f"<b>Phishing Probability:</b> {scan['phishing_probability'] * 100:.2f}%", styles['Normal']))
    elements.append(Spacer(1, 6))
    elements.append(Paragraph(f"<b>Scan Date:</b> {scan['scanned_at'][:10] if scan['scanned_at'] else 'N/A'}", styles['Normal']))
    elements.append(Spacer(1, 24))
    
    # Features Table
    if scan['features']:
        elements.append(Paragraph("<b>Extracted Features:</b>", styles['Heading2']))
        elements.append(Spacer(1, 12))
        
        data = [['Feature', 'Value']]
        for key, value in scan['features'].items():
            data.append([key, str(value)])
        
        table = Table(data, colWidths=[200, 200])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
        ]))
        elements.append(table)
    
    doc.build(elements)
    buffer.seek(0)
    
    from flask import send_file
    return send_file(
        buffer,
        as_attachment=True,
        download_name=f"phishscan_scan_{scan_id}_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
        mimetype='application/pdf'
    )


if __name__ == "__main__":
    # Development server
    app.run(host="127.0.0.1", port=5000, debug=True)
