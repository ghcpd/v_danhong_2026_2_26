"""Tests for Authentication and Cryptography vulnerabilities

These tests will FAIL initially because authentication vulnerabilities exist.
Fix the vulnerabilities to make the tests pass.
"""
import pytest
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.app import app
from src.database.db import db
import hashlib


@pytest.fixture
def client():
    """Create test client"""
    app.config['TESTING'] = True
    with app.test_client() as client:
        with app.app_context():
            db.init_database()
        yield client


def test_plain_text_password_storage(client):
    """
    Vulnerability: Passwords stored in plain text
    Location: src/auth/login.py - register_user() method
    Fix: Hash passwords using bcrypt or argon2 before storage
    
    Current behavior: Passwords stored as plain text in database
    Expected behavior: Passwords should be hashed
    """
    # Register a user
    password = 'MySecurePassword123'
    client.post('/api/register', json={
        'username': 'secureuser',
        'password': password,
        'email': 'secure@test.com'
    })
    
    # Get user data (exploiting the vulnerable endpoint)
    response = client.get('/api/users')
    data = response.get_json()
    users = data['users']
    
    # Find our user
    test_user = None
    for user in users:
        if user['username'] == 'secureuser':
            test_user = user
            break
    
    assert test_user is not None, "User should exist"
    
    # Test FAILS initially because password is stored in plain text
    assert test_user['password'] != password, \
        "Password should not be stored in plain text"
    
    # Password should be hashed (not equal to original)
    assert len(test_user['password']) > len(password), \
        "Stored password should be a hash (longer than original)"


def test_weak_password_hashing(client):
    """
    Vulnerability: Weak cryptographic hashing (MD5)
    Location: src/auth/login.py - create_session_token() method
    Fix: Use secure hashing algorithms (SHA256 minimum, prefer bcrypt/argon2)
    
    Current behavior: MD5 used for token generation
    Expected behavior: Should use secure hashing
    """
    # Register and login
    client.post('/api/register', json={
        'username': 'hashtest',
        'password': 'password123',
        'email': 'hash@test.com'
    })
    
    response = client.post('/api/login', json={
        'username': 'hashtest',
        'password': 'password123'
    })
    
    data = response.get_json()
    token = data['token']
    
    # MD5 produces 32 character hex string
    # Test FAILS if token is MD5 hash
    assert len(token) != 32 or not all(c in '0123456789abcdef' for c in token), \
        "Token should not be a simple MD5 hash (32 hex chars)"


def test_session_contains_sensitive_data(client):
    """
    Vulnerability: Sensitive data stored in session
    Location: src/auth/login.py - login_user() method
    Fix: Don't store passwords or sensitive data in session
    
    Current behavior: Password stored in session
    Expected behavior: Session should not contain sensitive data
    """
    # Register and login
    client.post('/api/register', json={
        'username': 'sessiontest',
        'password': 'mypassword',
        'email': 'session@test.com'
    })
    
    with client.session_transaction() as sess:
        # Clear any existing session
        sess.clear()
    
    response = client.post('/api/login', json={
        'username': 'sessiontest',
        'password': 'mypassword'
    })
    
    # Check session doesn't contain password
    with client.session_transaction() as sess:
        # Test FAILS initially because password is in session
        assert 'password' not in sess, \
            "Session should not contain user password"
        
        # Also check session values don't contain the password string
        for key, value in sess.items():
            if isinstance(value, str):
                assert 'mypassword' not in value.lower(), \
                    f"Session[{key}] contains password"


def test_weak_token_validation(client):
    """
    Vulnerability: Weak or missing token validation
    Location: src/auth/login.py - verify_token() method
    Fix: Implement proper token validation with expiration
    
    Current behavior: Any non-empty token is considered valid
    Expected behavior: Tokens should be validated properly
    """
    from src.auth.login import verify_token
    
    # Test FAILS initially because weak validation accepts any token
    assert verify_token('fake_token_123') == False, \
        "Random token should not be valid"
    
    assert verify_token('') == False, \
        "Empty token should not be valid"
    
    assert verify_token('a') == False, \
        "Single character should not be valid token"


def test_hard_coded_credentials(client):
    """
    Vulnerability: Hard-coded credentials in source code
    Location: config/settings.py
    Fix: Use environment variables or secure secret management
    
    Current behavior: Credentials hard-coded in config
    Expected behavior: Credentials should come from secure sources
    """
    from config import settings
    
    # Test FAILS initially because credentials are hard-coded
    # Check if SECRET_KEY looks like a development key
    assert not ('secret' in settings.SECRET_KEY.lower() and 
                ('123' in settings.SECRET_KEY or 'test' in settings.SECRET_KEY.lower())), \
        "SECRET_KEY appears to be a hard-coded development key"
    
    # Check API key doesn't look like a dummy key
    assert not settings.API_KEY.startswith('sk_live_'), \
        "API_KEY should not be a hard-coded production-like key"
    
    # Admin password should not be hard-coded
    assert not hasattr(settings, 'ADMIN_PASSWORD') or settings.ADMIN_PASSWORD is None, \
        "Admin password should not be hard-coded in settings"


def test_cookie_security_flags(client):
    """
    Vulnerability: Insecure cookie settings
    Location: src/app.py - Flask configuration
    Fix: Enable HttpOnly, Secure, and SameSite flags
    
    Current behavior: Cookies lack security flags
    Expected behavior: Cookies should have proper security flags
    """
    # Register and login to create session
    client.post('/api/register', json={
        'username': 'cookietest',
        'password': 'password',
        'email': 'cookie@test.com'
    })
    
    response = client.post('/api/login', json={
        'username': 'cookietest',
        'password': 'password'
    })
    
    # Check cookie flags
    cookies = response.headers.getlist('Set-Cookie')
    
    # Test FAILS if cookies lack security flags
    session_cookie = None
    for cookie in cookies:
        if 'session=' in cookie:
            session_cookie = cookie
            break
    
    if session_cookie:
        # Test FAILS initially because HttpOnly is disabled
        assert 'HttpOnly' in session_cookie, \
            "Session cookie should have HttpOnly flag"


def test_api_key_exposure(client):
    """
    Vulnerability: API keys exposed in responses
    Location: src/auth/login.py - login_user() method
    Fix: Never return API keys or tokens in responses
    
    Current behavior: API tokens exposed in login response
    Expected behavior: Sensitive tokens should not be exposed
    """
    # Login
    response = client.post('/api/login', json={
        'username': 'admin',
        'password': 'admin123'
    })
    
    data = response.get_json()
    
    # Test FAILS initially because API token is exposed
    if 'user' in data:
        user_data = data['user']
        assert 'api_token' not in user_data or user_data['api_token'] is None, \
            "API token should not be exposed in login response"
