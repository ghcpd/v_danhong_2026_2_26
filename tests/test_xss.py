"""Tests for Cross-Site Scripting (XSS) vulnerabilities

These tests will FAIL initially because XSS vulnerabilities exist.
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


def test_xss_in_post_content(client):
    """
    Vulnerability: Stored XSS in blog post content
    Location: src/api/posts.py - create_post() and view_post() methods
    Fix: Sanitize user input and escape HTML in templates
    
    Current behavior: JavaScript code is stored and executed
    Expected behavior: JavaScript should be escaped or sanitized
    """
    # Register and login
    client.post('/api/register', json={
        'username': 'xsstest',
        'password': 'password',
        'email': 'xss@test.com'
    })
    
    client.post('/api/login', json={
        'username': 'xsstest',
        'password': 'password'
    })
    
    # Create post with XSS payload
    xss_payload = '<script>alert("XSS")</script>'
    response = client.post('/api/posts', json={
        'title': 'Test Post',
        'content': xss_payload
    })
    
    post_id = response.get_json()['post_id']
    
    # Retrieve the post via view endpoint
    response = client.get(f'/posts/{post_id}/view')
    html_content = response.get_data(as_text=True)
    
    # Test FAILS initially because script tag is not escaped
    assert '<script>' not in html_content, "Script tags should be escaped or removed"
    assert '&lt;script&gt;' in html_content or xss_payload not in html_content, \
        "XSS payload should be escaped or sanitized"


def test_xss_in_post_title(client):
    """
    Vulnerability: Stored XSS in post title
    Location: src/api/posts.py - view_post() method
    Fix: Escape HTML in title display
    
    Current behavior: HTML in titles is rendered directly
    Expected behavior: HTML should be escaped
    """
    # Register and login
    client.post('/api/register', json={
        'username': 'xsstest2',
        'password': 'password',
        'email': 'xss2@test.com'
    })
    
    client.post('/api/login', json={
        'username': 'xsstest2',
        'password': 'password'
    })
    
    # Create post with XSS in title
    xss_title = '<img src=x onerror="alert(1)">'
    response = client.post('/api/posts', json={
        'title': xss_title,
        'content': 'Normal content'
    })
    
    post_id = response.get_json()['post_id']
    
    # View the post
    response = client.get(f'/posts/{post_id}/view')
    html_content = response.get_data(as_text=True)
    
    # Test FAILS initially
    assert 'onerror=' not in html_content or '&lt;img' in html_content, \
        "HTML event handlers should be escaped"


def test_reflected_xss_in_search(client):
    """
    Vulnerability: Reflected XSS in search error messages
    Location: src/api/posts.py - search_posts() method
    Fix: Escape user input in error messages
    
    Current behavior: Search terms reflected without escaping
    Expected behavior: User input should be escaped in responses
    """
    # Attempt XSS through search parameter
    xss_search = '<script>alert("reflected")</script>'
    response = client.get(f'/api/posts/search?q={xss_search}')
    
    # Even if search fails, the response should not contain unescaped script
    response_text = response.get_data(as_text=True)
    
    # Test FAILS initially if script tag appears unescaped
    assert '<script>' not in response_text, "Script tags should not appear unescaped in responses"


def test_xss_prevention_in_api_response(client):
    """
    Vulnerability: XSS through API JSON responses
    Location: src/api/posts.py - get_posts() method
    Fix: Ensure content-type is application/json and data is properly encoded
    
    Current behavior: API might return content without proper encoding
    Expected behavior: XSS payloads should be safe in JSON responses
    """
    # Register and login
    client.post('/api/register', json={
        'username': 'apitest',
        'password': 'password',
        'email': 'api@test.com'
    })
    
    client.post('/api/login', json={
        'username': 'apitest',
        'password': 'password'
    })
    
    # Create post with XSS payload
    response = client.post('/api/posts', json={
        'title': 'API Test',
        'content': '<script>alert("api")</script>'
    })
    
    # Get posts via API
    response = client.get('/api/posts')
    
    # Verify content-type is JSON
    assert response.content_type == 'application/json', \
        "API should return proper JSON content-type"
    
    # JSON responses should be safe from XSS when properly handled by client
    data = response.get_json()
    posts = data['posts']
    
    # Verify the data structure is safe (not HTML rendered)
    assert isinstance(posts, list), "Response should be structured JSON data"


def test_xss_in_error_messages(client):
    """
    Vulnerability: XSS in error messages
    Location: Multiple locations with error handling
    Fix: Escape user input in all error messages
    
    Current behavior: User input reflected in error messages
    Expected behavior: Error messages should escape user input
    """
    # Attempt to trigger error with XSS payload
    xss_payload = '<script>alert("error")</script>'
    response = client.get(f'/api/files/download?file={xss_payload}')
    
    response_data = response.get_json()
    
    if response_data:
        # Check all fields in error response
        for key, value in response_data.items():
            if isinstance(value, str):
                # Test FAILS if unescaped script tag appears
                assert '<script>' not in value, \
                    f"Error message field '{key}' contains unescaped HTML"
