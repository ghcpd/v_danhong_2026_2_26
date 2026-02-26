"""Application configuration settings"""
import os

# VULNERABILITY: Hard-coded credentials
DATABASE_URL = "sqlite:///blog.db"
SECRET_KEY = "super_secret_key_12345"
API_KEY = "sk_live_51HxYz2KPqrs123456789"
ADMIN_PASSWORD = "admin123"

# Application settings
DEBUG = True
HOST = "0.0.0.0"
PORT = 5000

# File upload settings
UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), "..", "uploads")
ALLOWED_EXTENSIONS = {'txt', 'pdf', 'png', 'jpg', 'jpeg', 'gif'}

# Database settings
DB_PATH = os.path.join(os.path.dirname(__file__), "..", "blog.db")
