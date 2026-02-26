"""Tests for Broken Access Control vulnerabilities

These tests will FAIL initially because access control vulnerabilities exist.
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


def test_unauthorized_post_deletion(client):
    """
    Vulnerability: Missing authorization check on delete operation
    Location: src/api/posts.py - delete_post() method
    Fix: Verify user owns the post or is admin before deletion
    
    Current behavior: Anyone can delete any post
    Expected behavior: Only post owner or admin can delete
    """
    # Create two users
    client.post('/api/register', json={
        'username': 'user1',
        'password': 'pass1',
        'email': 'user1@test.com'
    })
    
    client.post('/api/register', json={
        'username': 'user2',
        'password': 'pass2',
        'email': 'user2@test.com'
    })
    
    # User1 creates a post
    client.post('/api/login', json={'username': 'user1', 'password': 'pass1'})
    response = client.post('/api/posts', json={
        'title': 'User1 Post',
        'content': 'This is user1 content'
    })
    post_id = response.get_json()['post_id']
    client.post('/api/logout')
    
    # User2 tries to delete user1's post
    client.post('/api/login', json={'username': 'user2', 'password': 'pass2'})
    response = client.delete(f'/api/posts/{post_id}')
    
    # Test FAILS initially because deletion is allowed
    assert response.status_code in [403, 401], \
        "Non-owner should not be able to delete others' posts"


def test_privilege_escalation_via_promote(client):
    """
    Vulnerability: Any authenticated user can promote themselves to admin
    Location: src/api/users.py - promote_user() method
    Fix: Only existing admins should be able to promote users
    
    Current behavior: Any logged-in user can promote anyone to admin
    Expected behavior: Only admins can promote users
    """
    # Register regular user
    client.post('/api/register', json={
        'username': 'regularuser',
        'password': 'password',
        'email': 'regular@test.com'
    })
    
    # Login as regular user
    response = client.post('/api/login', json={
        'username': 'regularuser',
        'password': 'password'
    })
    
    user_id = response.get_json()['user']['id']
    
    # Try to promote self to admin
    response = client.post(f'/api/users/{user_id}/promote')
    
    # Test FAILS initially because promotion succeeds
    assert response.status_code == 403, \
        "Non-admin user should not be able to promote anyone"


def test_mass_assignment_vulnerability(client):
    """
    Vulnerability: Mass assignment allows updating protected fields
    Location: src/api/users.py - update_profile() method
    Fix: Whitelist allowed fields, prevent updating is_admin, id, etc.
    
    Current behavior: Can update any user field including is_admin
    Expected behavior: Only safe fields should be updatable
    """
    # Register and login
    client.post('/api/register', json={
        'username': 'masstest',
        'password': 'password',
        'email': 'mass@test.com'
    })
    
    client.post('/api/login', json={
        'username': 'masstest',
        'password': 'password'
    })
    
    # Try to escalate privileges via profile update
    response = client.put('/api/users/profile', json={
        'is_admin': '1',
        'email': 'newemail@test.com'
    })
    
    # Get user info to check
    response = client.get('/api/users')
    users = response.get_json()['users']
    
    test_user = None
    for user in users:
        if user['username'] == 'masstest':
            test_user = user
            break
    
    # Test FAILS initially because is_admin can be updated
    assert test_user['is_admin'] == 0, \
        "Users should not be able to escalate privileges via profile update"


def test_idor_user_data_access(client):
    """
    Vulnerability: IDOR - Users can access other users' data
    Location: src/api/users.py - get_user() method
    Fix: Verify user has permission to view requested user data
    
    Current behavior: Any user can view any other user's sensitive data
    Expected behavior: Users should only access their own data (or public fields)
    """
    # Create two users
    client.post('/api/register', json={
        'username': 'victim',
        'password': 'victimpass',
        'email': 'victim@test.com'
    })
    
    response = client.post('/api/login', json={
        'username': 'victim',
        'password': 'victimpass'
    })
    victim_id = response.get_json()['user']['id']
    client.post('/api/logout')
    
    client.post('/api/register', json={
        'username': 'attacker',
        'password': 'attackerpass',
        'email': 'attacker@test.com'
    })
    
    client.post('/api/login', json={
        'username': 'attacker',
        'password': 'attackerpass'
    })
    
    # Attacker tries to access victim's data
    response = client.get(f'/api/users/{victim_id}')
    
    # Test FAILS initially because access is allowed
    if response.status_code == 200:
        user_data = response.get_json()
        # Should not expose sensitive fields
        assert 'password' not in user_data, \
            "Password should never be exposed"
        assert 'api_token' not in user_data, \
            "API token should not be exposed to other users"


def test_unauthenticated_users_list_access(client):
    """
    Vulnerability: Sensitive endpoint accessible without authentication
    Location: src/api/users.py - get_users() method
    Fix: Require authentication and authorization for user list
    
    Current behavior: Anyone can access full user list with passwords
    Expected behavior: Should require authentication and hide sensitive data
    """
    # Try to access users list without authentication
    response = client.get('/api/users')
    
    # Test FAILS initially because endpoint is accessible
    # Either should require auth (401) or hide sensitive data
    if response.status_code == 200:
        users = response.get_json()['users']
        
        # If accessible, should not contain passwords
        for user in users:
            assert 'password' not in user or user['password'] is None, \
                "User list should not contain passwords"
            assert 'api_token' not in user or user['api_token'] is None, \
                "User list should not contain API tokens"
    else:
        # Should require authentication
        assert response.status_code == 401, \
            "User list should require authentication"


def test_delete_user_without_authorization(client):
    """
    Vulnerability: User deletion without proper authorization
    Location: src/api/users.py - delete_user() method
    Fix: Only admins should delete users, users shouldn't delete themselves
    
    Current behavior: Weak authorization check (session-based)
    Expected behavior: Strong authorization with admin verification
    """
    # Create regular user
    client.post('/api/register', json={
        'username': 'deleteme',
        'password': 'password',
        'email': 'delete@test.com'
    })
    
    response = client.post('/api/login', json={
        'username': 'deleteme',
        'password': 'password'
    })
    
    user_id = response.get_json()['user']['id']
    
    # Try to delete another user without being admin
    # First, try to delete user 1 (likely admin)
    response = client.delete('/api/users/1')
    
    # Test FAILS initially if delete succeeds without proper admin check
    assert response.status_code == 403, \
        "Non-admin should not be able to delete users"


def test_hard_coded_api_key_bypass(client):
    """
    Vulnerability: Hard-coded API key for admin access
    Location: src/api/users.py - get_admin_users() method
    Fix: Use proper authentication and don't hard-code credentials
    
    Current behavior: API key is hard-coded in config
    Expected behavior: Dynamic API key management
    """
    from config import settings
    
    # Try to access admin endpoint with hard-coded key
    response = client.get('/api/admin/users', 
                          headers={'X-API-Key': settings.API_KEY})
    
    # This test checks if the hard-coded key works (it shouldn't in production)
    # The fix should involve not having hard-coded keys at all
    assert response.status_code != 200 or settings.API_KEY is None, \
        "Hard-coded API keys should not be used for authentication"
