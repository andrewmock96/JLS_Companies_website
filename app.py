from pathlib import Path
import re
from urllib.parse import urlparse
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, Response
import os
from dotenv import load_dotenv
from flask_wtf.csrf import CSRFError, CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_talisman import DENY, Talisman
from flask_caching import Cache

load_dotenv()

app = Flask(__name__)
BASE_DIR = Path(__file__).resolve().parent

# ==============================
# Config / Secrets
# ==============================
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-only-secret")

FLASK_ENV = os.environ.get("FLASK_ENV", "production").lower()
if FLASK_ENV not in {"development", "production"}:
    raise RuntimeError("FLASK_ENV must be either 'development' or 'production'.")
IS_PRODUCTION = FLASK_ENV == "production"
SITE_URL = os.environ.get("SITE_URL", "https://jlscompanies.com").rstrip("/")
RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")

def require_https_url(name, value):
    parsed = urlparse(value or "")
    if parsed.scheme != "https" or not parsed.netloc:
        raise RuntimeError(f"{name} must be a valid HTTPS URL in production.")


if IS_PRODUCTION:
    if app.secret_key == "dev-only-secret" or len(app.secret_key) < 32:
        raise RuntimeError("FLASK_SECRET_KEY must be set to at least 32 characters in production.")
    require_https_url("SITE_URL", SITE_URL)

# ==============================
# Security settings
# ==============================
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SECURE"] = IS_PRODUCTION
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

# ==============================
# Cache
# ==============================
app.config["CACHE_TYPE"] = "SimpleCache"
app.config["CACHE_DEFAULT_TIMEOUT"] = 3600  # 1 hour
cache = Cache(app)

# ==============================
# Extensions
# ==============================
Talisman(
    app,
    content_security_policy={
        "default-src": ["'self'"],
        "script-src": ["'self'"],
        "style-src": ["'self'", "https://fonts.googleapis.com"],
        "font-src": ["'self'", "https://fonts.gstatic.com"],
        "img-src": ["'self'", "data:", "https:"],
        "connect-src": ["'self'"],
        "frame-ancestors": ["'none'"],
        "base-uri": ["'self'"],
        "form-action": ["'self'"],
        "object-src": ["'none'"],
    },
    content_security_policy_nonce_in=["script-src"],
    frame_options=DENY,
    force_https=IS_PRODUCTION,
    permissions_policy={
        "browsing-topics": "()",
        "camera": "()",
        "microphone": "()",
        "geolocation": "()",
        "payment": "()",
        "usb": "()",
    },
    session_cookie_secure=IS_PRODUCTION,
    strict_transport_security=IS_PRODUCTION,
    strict_transport_security_max_age=31536000,
    strict_transport_security_include_subdomains=True,
)

csrf = CSRFProtect(app)

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri=RATELIMIT_STORAGE_URI,
)

# ==============================
# Helpers
# ==============================
def load_legal_document(filename: str):
    lines = (BASE_DIR / filename).read_text(encoding="utf-8").splitlines()
    blocks = []

    for line in lines[1:]:
        text = line.strip()
        if not text:
            continue

        if text.lower().startswith("last updated:"):
            block_type = "updated"
        elif re.match(r"^\d+\.\s", text):
            block_type = "heading"
        elif text.isupper() and len(text) < 80:
            block_type = "callout"
        elif text.endswith(":") and len(text) < 100:
            block_type = "subheading"
        else:
            block_type = "paragraph"

        blocks.append({"type": block_type, "text": text})

    return blocks


# ==============================
# Routes
# ==============================
@app.context_processor
def inject_site_metadata():
    return {
        "site_url": SITE_URL,
        "business_name": "JLS Companies",
        "business_phone": os.environ.get("BUSINESS_PHONE", ""),
        "business_phone_display": os.environ.get("BUSINESS_PHONE_DISPLAY", ""),
        "business_email": os.environ.get("BUSINESS_EMAIL", ""),
    }


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/services")
def services():
    return render_template("services.html")


@app.route("/gallery")
def gallery():
    return render_template("gallery.html")

@app.route('/robots.txt')
@limiter.exempt
def robots():
    with open('static/robots.txt', 'r', encoding='utf-8') as f:
        text = f.read()
    return Response(text, mimetype='text/plain')


@app.route('/sitemap.xml')
@limiter.exempt
def sitemap():
    with open('static/sitemap.xml', 'r', encoding='utf-8') as f:
        xml = f.read()
    return Response(xml, mimetype='application/xml')

@app.route("/contact", methods=["GET", "POST"])
@limiter.limit("5 per minute", methods=["POST"])
def contact():
    if request.method == "POST":
        app.logger.warning("Blocked contact submission: no delivery destination is configured.")
        flash("Online requests are not connected yet. No information was sent.", "error")
        return render_template("contact.html"), 503

    return render_template("contact.html")


@app.route("/privacy")
def privacy():
    return render_template("privacy.html", legal_blocks=load_legal_document("privacy_policy.txt"))


@app.route("/terms")
def terms():
    return render_template("terms.html", legal_blocks=load_legal_document("terms_of_service.txt"))


@app.errorhandler(429)
def ratelimit_handler(e):
    return jsonify({"error": "Too many requests. Please try again later."}), 429


@app.errorhandler(CSRFError)
def csrf_error_handler(e):
    if request.path == "/contact":
        flash("Your form session expired. Please review your information and submit again.", "error")
        return redirect(url_for("contact"))
    return "Bad request.", 400


@app.errorhandler(404)
def not_found_handler(e):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Not found."}), 404
    return "Not found.", 404


@app.errorhandler(413)
def request_too_large_handler(e):
    if request.path == "/contact":
        flash("Your submission was too large. Please shorten the project details and try again.", "error")
        return redirect(url_for("contact"))
    return "Request too large.", 413


@app.errorhandler(500)
def internal_server_error_handler(e):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Internal server error."}), 500
    return "Internal server error.", 500


@app.after_request
def add_security_headers(response):
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    return response

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
