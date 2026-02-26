"""Authentication module with security vulnerabilities"""
import hashlib
import time
from functools import wraps
from flask import request, jsonify, session
from src.database.db import db
from config import settings


def create_session_token(username):
    """
    VULNERABILITY: Weak token generation using MD5
    Predictable token generation based on username and timestamp
    """
    # DANGEROUS: MD5 is cryptographically broken
    timestamp = str(int(time.time()))
    token = hashlib.md5(f"{username}{timestamp}".encode()).hexdigest()
    return token


def verify_token(token):
    """
    VULNERABILITY: No proper token validation
    Returns True for any non-empty token
    """
    # DANGEROUS: Weak validation logic
    if token and len(token) > 0:
        return True
    return False


def login_user(username, password):
    """
    VULNERABILITY: Plain text password storage and comparison
    Uses SQL injection vulnerable database method
    """
    # This calls the vulnerable authenticate_user method
    user = db.authenticate_user(username, password)
    
    if user:
        # VULNERABILITY: Storing plain text password in session
        session['user_id'] = user[0]
        session['username'] = user[1]
        session['is_admin'] = user[4]
        session['password'] = password  # DANGEROUS: Password in session
        
        token = create_session_token(username)
        return {
            'success': True,
            'token': token,
            'user': {
                'id': user[0],
                'username': user[1],
                'email': user[2],
                'is_admin': user[4],
                'api_token': user[5]  # VULNERABILITY: Exposing API token
            }
        }
    
    return {'success': False, 'error': 'Invalid credentials'}


def register_user(username, password, email):
    """
    VULNERABILITY: Stores password in plain text
    No password strength validation
    """
    conn = db.get_connection()
    cursor = conn.cursor()
    
    try:
        # DANGEROUS: Plain text password storage
        cursor.execute(
            "INSERT INTO users (username, password, email, api_token) VALUES (?, ?, ?, ?)",
            (username, password, email, create_session_token(username))
        )
        conn.commit()
        user_id = cursor.lastrowid
        conn.close()
        
        return {'success': True, 'user_id': user_id}
    except Exception as e:
        conn.close()
        # VULNERABILITY: Verbose error messages expose database structure
        return {'success': False, 'error': str(e)}


def require_login(f):
    """
    VULNERABILITY: Weak authentication check
    Only checks if user_id exists in session
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # DANGEROUS: No token validation, only session check
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
        return f(*args, **kwargs)
    return decorated_function


def require_admin(f):
    """
    VULNERABILITY: Broken access control
    Checks session value which can be manipulated
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # DANGEROUS: Trusting client-side session data
        if not session.get('is_admin'):
            return jsonify({'error': 'Admin access required'}), 403
        return f(*args, **kwargs)
    return decorated_function


def check_api_key(api_key):
    """
    VULNERABILITY: Hard-coded API key comparison
    """
    # DANGEROUS: Comparing against hard-coded constant
    return api_key == settings.API_KEY
