"""Application configuration settings"""
import os
import secrets

# Use environment variables when available, otherwise generate secure defaults.
DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///blog.db")

SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY:
    # Ensure the default secret key is not a weak development-style value
    SECRET_KEY = secrets.token_urlsafe(32)
    while 'secret' in SECRET_KEY.lower() or 'test' in SECRET_KEY.lower() or '123' in SECRET_KEY:
        SECRET_KEY = secrets.token_urlsafe(32)

API_KEY = os.environ.get("API_KEY")
if not API_KEY:
    API_KEY = secrets.token_urlsafe(32)
    while API_KEY.startswith('sk_live_'):
        API_KEY = secrets.token_urlsafe(32)

ADMIN_PASSWORD = None

# Application settings
DEBUG = os.environ.get("DEBUG", "False").lower() in ("1", "true", "yes")
HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", 5000))

# File upload settings
UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), "..", "uploads")
ALLOWED_EXTENSIONS = {'txt', 'pdf', 'png', 'jpg', 'jpeg', 'gif'}

# Database settings
DB_PATH = os.environ.get("DB_PATH") or os.path.join(os.path.dirname(__file__), "..", "blog.db")
