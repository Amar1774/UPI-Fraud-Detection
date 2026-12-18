import os
import re
import sqlite3


from flask import Flask, request, jsonify, send_from_directory, session
from werkzeug.security import generate_password_hash, check_password_hash
from flask_cors import CORS


app = Flask(__name__, static_folder='.')

app.secret_key = os.environ.get('SECRET_KEY', 'payguard-upi-dev-secret-key')

# Allow GitHub Pages frontend to communicate with Render backend
CORS(
    app,
    origins=["https://amar1774.github.io"],
    supports_credentials=True
)

# Enable secure session cookies across different domains
app.config.update(
    SESSION_COOKIE_SAMESITE="None",
    SESSION_COOKIE_SECURE=True
)

DB_PATH = 'upi_fraud.db'

TRUSTED_HANDLES = {
    'okaxis', 'okhdfcbank', 'okicici', 'oksbi',
    'ybl', 'ibl', 'axl', 'paytm', 'upi', 'apl',
    'icici', 'sbi', 'hdfcbank', 'kotak', 'fbl', 'barodampay'
}


SUSPICIOUS_KEYWORDS = [
    'urgent', 'emergency', 'pay now', 'immediately', 'lottery',
    'refund', 'kyc', 'verify', 'prize', 'otp', 'cashback',
    'winner', 'claim', 'blocked', 'customs', 'fee'
]




def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        conn.execute('''
            CREATE TABLE IF NOT EXISTS checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                upi_id TEXT NOT NULL,
                amount REAL NOT NULL,
                description TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        conn.execute('''
            CREATE TABLE IF NOT EXISTS blacklist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                upi_id TEXT UNIQUE NOT NULL,
                reason TEXT NOT NULL,
                reported_by TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')


def analyze_transaction(upi_id, amount, description):
    risk_score = 0
    reasons = []
    upi_clean = upi_id.strip().lower()
    is_blacklisted = False
    handle_status = "Unknown"

    # 1. Check Blacklist Database
    with get_db() as conn:
        flagged = conn.execute(
            "SELECT reason FROM blacklist WHERE LOWER(upi_id) = ?",
            (upi_clean,)
        ).fetchone()

    if flagged:
        is_blacklisted = True
        risk_score += 90
        reasons.append(f"Blacklisted UPI ID: {flagged['reason']}")

    # 2. Validate UPI Format & Bank Handle
    if not re.match(r'^[\w.-]+@[\w]+$', upi_clean):
        risk_score += 35
        handle_status = "Invalid Format"
        reasons.append("Invalid UPI ID structure (expected name@bankhandle).")
    else:
        handle = upi_clean.split('@')[1]
        if handle in TRUSTED_HANDLES:
            handle_status = "Verified Handle"
        else:
            handle_status = "Unverified Handle"
            risk_score += 15
            reasons.append(f"Uncommon bank handle '@{handle}' — double-check the recipient.")

    # 3. Amount Analysis
    if amount <= 0:
        risk_score += 50
        reasons.append("Invalid transaction amount (must be greater than ₹0).")
    elif amount >= 100000:
        risk_score += 40
        reasons.append("High-value transfer (₹1,00,000 or more).")
    elif amount >= 50000:
        risk_score += 20
        reasons.append("Elevated transfer amount (₹50,000+).")

    # 4. Social Engineering / Phishing Keyword Check
    desc_lower = description.lower()
    matched_words = [kw for kw in SUSPICIOUS_KEYWORDS if kw in desc_lower]
    if matched_words:
        risk_score += min(45, len(matched_words) * 20)
        reasons.append(f"Suspicious wording detected: {', '.join(matched_words)}.")

    # 5. Final Score & Risk Level
    risk_score = min(100, risk_score)
    if risk_score >= 70:
        risk_level = "High"
    elif risk_score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    if not reasons:
        reasons.append("No red flags detected. UPI format, amount, and note look standard.")

    return {
        "upi_id": upi_clean,
        "amount": amount,
        "description": description,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "handle_status": handle_status,
        "is_blacklisted": is_blacklisted,
        "reasons": reasons
    }


@app.route('/')
def index():
    return send_from_directory(app.static_folder, 'index.html')


@app.route('/api/me', methods=['GET'])
def get_current_user():
    if 'username' not in session:
        return jsonify({"authenticated": False}), 401
    return jsonify({"authenticated": True, "username": session['username']})


@app.route('/api/register', methods=['POST'])
def register():
    data = request.get_json() or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if len(username) < 3:
        return jsonify({"message": "Username must be at least 3 characters."}), 400
    if len(password) < 6:
        return jsonify({"message": "Password must be at least 6 characters."}), 400

    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, generate_password_hash(password))
            )
    except sqlite3.IntegrityError:
        return jsonify({"message": "That username is already taken."}), 409

    return jsonify({"message": "Account created! You can now sign in."}), 201


@app.route('/api/login', methods=['POST'])
def login():
    data = request.get_json() or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    with get_db() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"message": "Invalid username or password."}), 401

    session['username'] = username
    return jsonify({"message": "Signed in successfully.", "username": username})


@app.route('/api/logout', methods=['POST'])
def logout():
    session.pop('username', None)
    return jsonify({"message": "Logged out."})


@app.route('/api/check_fraud', methods=['POST'])
def check_fraud_api():
    if 'username' not in session:
        return jsonify({"message": "Please sign in first."}), 401

    data = request.get_json() or {}
    upi_id = (data.get('upi_id') or "").strip()
    description = (data.get('description') or "").strip()
    raw_amount = data.get('amount')

    if not upi_id or not description or raw_amount in (None, ''):
        return jsonify({"message": "All fields are required."}), 400

    try:
        amount = float(raw_amount)
    except (TypeError, ValueError):
        return jsonify({"message": "Please enter a valid number for the amount."}), 400

    result = analyze_transaction(upi_id, amount, description)

    with get_db() as conn:
        conn.execute(
            """INSERT INTO checks (username, upi_id, amount, description, risk_score, risk_level)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (session['username'], result['upi_id'], amount, description, result['risk_score'], result['risk_level'])
        )

    return jsonify(result)


@app.route('/api/dashboard', methods=['GET'])
def dashboard_data():
    if 'username' not in session:
        return jsonify({"message": "Unauthorized"}), 401

    user = session['username']
    with get_db() as conn:
        history_rows = conn.execute(
            """SELECT id, upi_id, amount, description, risk_score, risk_level, created_at
               FROM checks WHERE username = ? ORDER BY id DESC LIMIT 20""",
            (user,)
        ).fetchall()

        stats_row = conn.execute(
            """SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN risk_level = 'High' THEN 1 ELSE 0 END) AS high,
                SUM(CASE WHEN risk_level = 'Medium' THEN 1 ELSE 0 END) AS medium,
                SUM(CASE WHEN risk_level = 'Low' THEN 1 ELSE 0 END) AS low
               FROM checks WHERE username = ?""",
            (user,)
        ).fetchone()

        blacklist_rows = conn.execute(
            "SELECT id, upi_id, reason, reported_by, created_at FROM blacklist ORDER BY id DESC"
        ).fetchall()

    return jsonify({
        "stats": {
            "total": stats_row["total"] or 0,
            "high": stats_row["high"] or 0,
            "medium": stats_row["medium"] or 0,
            "low": stats_row["low"] or 0
        },
        "history": [dict(r) for r in history_rows],
        "blacklist": [dict(r) for r in blacklist_rows]
    })


@app.route('/api/blacklist', methods=['POST'])
def add_blacklist():
    if 'username' not in session:
        return jsonify({"message": "Unauthorized"}), 401

    data = request.get_json() or {}
    upi_id = (data.get('upi_id') or "").strip().lower()
    reason = (data.get('reason') or "Reported as fraudulent").strip()

    if not upi_id:
        return jsonify({"message": "UPI ID is required."}), 400

    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO blacklist (upi_id, reason, reported_by) VALUES (?, ?, ?)",
                (upi_id, reason, session['username'])
            )
    except sqlite3.IntegrityError:
        return jsonify({"message": "This UPI ID is already blacklisted."}), 409

    return jsonify({"message": f"{upi_id} added to scam blacklist."}), 201


@app.route('/api/blacklist/<int:item_id>', methods=['DELETE'])
def remove_blacklist(item_id):
    if 'username' not in session:
        return jsonify({"message": "Unauthorized"}), 401

    with get_db() as conn:
        conn.execute("DELETE FROM blacklist WHERE id = ?", (item_id,))

    return jsonify({"message": "Removed from blacklist."})


init_db()

if __name__ == '__main__':
    app.run(debug=True)
