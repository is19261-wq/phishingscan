# PHISHINGSCAN — Phishing URL Detection

A Flask web app that uses a Random Forest ML model to classify URLs as
**phishing** or **legitimate**. Includes mandatory user authentication,
an FAQ page, and a Contact Us page.

---

## Project structure

```
phishing_detector/
├── app.py                  # Flask web server with auth + routes
├── auth.py                 # User DB, password hashing, login_required
├── train_model.py          # Trains the ML model and saves it
├── feature_extraction.py   # Converts URLs into numeric features
├── requirements.txt        # Python dependencies
├── setup.bat               # One-click installer (Windows)
├── run.bat                 # One-click launcher (Windows)
├── data/
│   ├── urls.csv            # Labelled URL dataset (url, label)
│   ├── users.db            # SQLite user DB (auto-created)
│   └── secret.key          # Flask session key (auto-generated)
├── model/
│   └── phishing_model.pkl  # Saved model (created by train_model.py)
├── templates/
│   ├── base.html           # Shared header/footer/nav
│   ├── index.html          # Main scanner page
│   ├── login.html          # Login form
│   ├── signup.html         # Signup form
│   ├── faq.html            # FAQ page
│   └── contact.html        # Contact Us page
└── static/
    └── css/
        └── style.css       # Theme stylesheet
```

---

## Routes

| Method | Path       | Auth | Description                      |
|--------|-----------|------|----------------------------------|
| GET    | /signup   | no   | Create a new account             |
| GET/POST | /login  | no   | Log in                           |
| POST   | /logout   | yes  | Log out                          |
| GET    | /         | yes  | Main URL scanner page            |
| POST   | /predict  | yes  | Classify a URL                   |
| GET    | /faq      | yes  | Frequently asked questions       |
| GET    | /contact  | yes  | Contact information              |

All app pages require login. Visiting `/` while logged out redirects to
`/login`.

---

## Setup (Windows quick path)

1. Double-click **setup.bat** — installs everything and trains the model.
2. Double-click **run.bat** — starts the server and opens your browser.
3. On first visit, you'll land on the login page. Click **Create one** at
   the bottom to register.

## Setup (manual / Mac / Linux)

### 1. Create a virtual environment

```
python -m venv venv
venv\Scripts\activate          # Windows
source venv/bin/activate       # Mac/Linux
```

### 2. Install dependencies

```
pip install -r requirements.txt
```

### 3. Train the model

```
python train_model.py
```

### 4. Run the app

```
python app.py
```

Open **http://127.0.0.1:5000** in your browser.

---

## Authentication details (so you understand what's happening)

- **Where users are stored:** `data/users.db` — a SQLite file. Created
  automatically the first time the app starts. To wipe all accounts,
  just delete this file.
- **Passwords:** hashed with Werkzeug's PBKDF2 (salted). The plain
  password is never written to disk.
- **Sessions:** Flask sessions, signed with a key in `data/secret.key`
  (auto-generated on first run). To invalidate every existing session,
  delete that file.
- **Username rules:** 3–30 characters, letters / numbers / underscores only.
- **Password rules:** at least 6 characters.

---

## Customizing the contact info

The email address and phone number on the Contact Us page are passed
from the `/contact` route in `app.py`. Open `app.py`, find the `contact`
function near the bottom, and change these lines:

```python
return render_template(
    "contact.html",
    contact_email="eagles@iraq,mail",
    contact_phone="07700000000",
)
```

Save the file. If the dev server is running with `debug=True`, it
auto-reloads. Otherwise restart it.

---

## Customizing the FAQ

Open `templates/faq.html`. Each question is a `<details>` block:

```html
<details class="faq-item">
    <summary>
        <span class="faq-q-num">Q1</span>
        <span class="faq-q-text">Your question here?</span>
        <span class="faq-chevron">+</span>
    </summary>
    <div class="faq-answer">
        <p>Your answer here.</p>
    </div>
</details>
```

Copy/paste a block to add a new question. Edit the `Q1`, the question
text, and the answer.

---

## Things this project does NOT do (so you know the limits)

- It does **not** fetch the URL or render the page — it only analyzes
  the URL string itself.
- It does **not** use threat-intelligence feeds (Google Safe Browsing,
  VirusTotal). Adding one as a secondary check would make a much
  stronger system.
- It does **not** verify email addresses or send password-reset emails.
  If a user forgets their password, you'd need to delete and recreate
  their account from `data/users.db`, or build a real reset flow.
- It does **not** implement password-strength meters, account lockout
  after failed logins, or two-factor auth.

This is a teaching/learning demo. Don't deploy it as-is to the public
internet without adding HTTPS, rate limiting, and stronger auth.
