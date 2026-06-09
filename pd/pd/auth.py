"""
Authentication helpers for PhishingScan.

Provides:
- SQLite database setup for users
- Password hashing via werkzeug (comes with Flask, no extra dependency)
- A login_required decorator that protects routes from unauthenticated users
- Helper functions for creating users and verifying credentials

The user database is a single SQLite file at data/users.db.
It is created automatically on first run.
"""

import os
import re
import sqlite3
from functools import wraps
from flask import session, redirect, url_for, flash
from werkzeug.security import generate_password_hash, check_password_hash

DB_PATH = os.path.join("data", "users.db")


# ---------- Database setup ----------
def get_db():
    """Open a new SQLite connection. Caller must close it (or use 'with')."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row  # access columns by name
    return conn


def init_db():
    """Create the users and scan_history tables if they do not already exist."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                url TEXT NOT NULL,
                label TEXT NOT NULL,
                is_phishing INTEGER NOT NULL,
                confidence REAL NOT NULL,
                phishing_probability REAL NOT NULL,
                features TEXT NOT NULL,
                scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        """)
        conn.commit()


# ---------- Validation ----------
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,30}$")


def validate_credentials(username: str, password: str) -> str | None:
    """
    Return None if the username/password are acceptable, otherwise an
    error message string suitable for display to the user.
    """
    if not username or not password:
        return "Username and password are required."
    if not USERNAME_PATTERN.match(username):
        return ("Username must be 3-30 characters long and contain only "
                "letters, numbers, or underscores.")
    if len(password) < 6:
        return "Password must be at least 6 characters long."
    return None


# ---------- User operations ----------
def create_user(username: str, password: str) -> tuple[bool, str]:
    """
    Insert a new user. Returns (success, message).
    The password is hashed before storage; the plain password is never saved.
    """
    error = validate_credentials(username, password)
    if error:
        return False, error

    password_hash = generate_password_hash(password)
    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, password_hash),
            )
            conn.commit()
        return True, "Account created successfully."
    except sqlite3.IntegrityError:
        return False, "That username is already taken."


def verify_user(username: str, password: str):
    """
    Look up a user and check the password.
    Returns the user row (sqlite3.Row) on success, or None on failure.
    """
    if not username or not password:
        return None
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
    if row is None:
        return None
    if not check_password_hash(row["password_hash"], password):
        return None
    return row


# ---------- Decorator ----------
def login_required(view_func):
    """
    Wrap a view so it redirects to the login page if no user is logged in.

    Usage:
        @app.route("/secret")
        @login_required
        def secret():
            ...
    """
    @wraps(view_func)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access that page.", "info")
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)
    return wrapper


def current_username() -> str | None:
    """Return the logged-in user's username, or None if not logged in."""
    return session.get("username")


def current_user_id() -> int | None:
    """Return the logged-in user's ID, or None if not logged in."""
    return session.get("user_id")


# ---------- Scan history operations ----------
def save_scan(user_id: int, url: str, label: str, is_phishing: bool,
              confidence: float, phishing_probability: float, features: dict) -> bool:
    """
    Save a scan result to the database.
    Returns True on success, False on failure.
    """
    import json
    try:
        with get_db() as conn:
            conn.execute(
                """INSERT INTO scan_history 
                   (user_id, url, label, is_phishing, confidence, phishing_probability, features)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (user_id, url, label, 1 if is_phishing else 0, confidence,
                 phishing_probability, json.dumps(features))
            )
            conn.commit()
        return True
    except sqlite3.Error:
        return False


def get_scan_history(user_id: int, limit: int = 100) -> list:
    """
    Retrieve scan history for a user.
    Returns a list of scan records (as dicts), most recent first.
    """
    import json
    with get_db() as conn:
        rows = conn.execute(
            """SELECT id, url, label, is_phishing, confidence, 
                      phishing_probability, features, scanned_at
               FROM scan_history
               WHERE user_id = ?
               ORDER BY scanned_at DESC
               LIMIT ?""",
            (user_id, limit)
        ).fetchall()
    
    history = []
    for row in rows:
        history.append({
            "id": row["id"],
            "url": row["url"],
            "label": row["label"],
            "is_phishing": bool(row["is_phishing"]),
            "confidence": row["confidence"],
            "phishing_probability": row["phishing_probability"],
            "features": json.loads(row["features"]),
            "scanned_at": row["scanned_at"]
        })
    return history
