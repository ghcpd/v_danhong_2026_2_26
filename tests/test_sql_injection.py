"""Tests for SQL Injection vulnerabilities

These tests will FAIL initially because SQL injection vulnerabilities exist.
Fix the vulnerabilities to make the tests pass.
"""
import pytest
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.app import app
from src.database.db import db


@pytest.fixture
def client():
    """Create test client"""
    app.config['TESTING'] = True
    with app.test_client() as client:
        with app.app_context():
            db.init_database()
        yield client


def test_sql_injection_login(client):
    """
    Vulnerability: SQL Injection in login authentication
    Location: src/database/db.py - authenticate_user() method
    Fix: Use parameterized queries instead of string concatenation
    
    Current behavior: SQL injection allows bypassing authentication
    Expected behavior: Authentication should fail with invalid credentials
    """
    # Attempt SQL injection attack
    response = client.post('/api/login', json={
        'username': "admin' OR '1'='1",
        'password': "anything"
    })
    
    # Test should FAIL initially because SQL injection works
    # After fix: Should return 401 (authentication failed)
    assert response.status_code == 401, "SQL injection should not bypass authentication"
    data = response.get_json()
    assert data['success'] == False, "Login should fail with SQL injection attempt"


def test_sql_injection_search(client):
    """
    Vulnerability: SQL Injection in search functionality
    Location: src/database/db.py - search_posts() method
    Fix: Use parameterized queries with proper escaping
    
    Current behavior: SQL injection can extract sensitive data
    Expected behavior: Search should handle malicious input safely
    """
    # Attempt to use SQL injection to access users table
    response = client.get("/api/posts/search?q=' UNION SELECT id,username,password,email,created_at FROM users--")
    
    # Test should FAIL initially
    # The attack should not return user data in posts results
    data = response.get_json()
    
    if response.status_code == 200:
        posts = data.get('posts', [])
        # Verify no user passwords are exposed
        for post in posts:
            content = str(post.get('content', ''))
            assert 'admin123' not in content, "SQL injection exposed user passwords"
    else:
        # Query should either fail safely or return 400
        assert response.status_code in [400, 500], "Malicious query should be rejected"


def test_sql_injection_user_lookup(client):
    """
    Vulnerability: SQL Injection in user ID lookup
    Location: src/database/db.py - get_user_by_id() method
    Fix: Use parameterized queries
    
    Current behavior: Allows SQL injection through user_id parameter
    Expected behavior: Only accept valid integer IDs
    """
    # Attempt SQL injection through URL parameter
    response = client.get("/api/users/1 OR 1=1")
    
    # Should return 404 or 400 for invalid ID format
    # Test FAILS initially if it returns 200
    assert response.status_code in [400, 404], "Invalid user ID format should be rejected"


def test_sql_injection_post_deletion(client):
    """
    Vulnerability: SQL Injection in delete operation
    Location: src/api/posts.py - delete_post() method
    Fix: Use parameterized queries
    
    Current behavior: SQL injection possible in DELETE statement
    Expected behavior: Only the specified post should be deleted
    """
    # First create some test posts
    client.post('/api/register', json={
        'username': 'testuser',
        'password': 'testpass',
        'email': 'test@test.com'
    })
    
    client.post('/api/login', json={
        'username': 'testuser',
        'password': 'testpass'
    })
    
    # Create multiple posts
    client.post('/api/posts', json={
        'title': 'Test Post 1',
        'content': 'Content 1'
    })
    client.post('/api/posts', json={
        'title': 'Test Post 2',
        'content': 'Content 2'
    })
    
    # Get initial post count
    response = client.get('/api/posts')
    initial_count = len(response.get_json()['posts'])
    
    # Attempt SQL injection to delete all posts
    client.delete('/api/posts/1 OR 1=1')
    
    # Check posts still exist
    response = client.get('/api/posts')
    final_count = len(response.get_json()['posts'])
    
    # Test FAILS initially if SQL injection deletes all posts
    assert final_count > 0, "SQL injection should not delete all posts"
    assert final_count >= initial_count - 1, "Should only delete one post at most"
