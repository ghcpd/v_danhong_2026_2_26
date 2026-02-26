"""Tests for Sensitive Data Exposure vulnerabilities

These tests will FAIL initially because sensitive data is exposed.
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


def test_password_exposure_in_user_list(client):
    """
    Vulnerability: Passwords exposed in user list endpoint
    Location: src/api/users.py - get_users() method
    Fix: Remove password field from response
    
    Current behavior: All user passwords visible
    Expected behavior: Passwords should never be in API responses
    """
    response = client.get('/api/users')
    
    assert response.status_code == 200
    data = response.get_json()
    users = data['users']
    
    # Test FAILS initially because passwords are exposed
    for user in users:
        assert 'password' not in user or user['password'] is None, \
            "Passwords should not be included in user list response"


def test_api_token_exposure(client):
    """
    Vulnerability: API tokens exposed in user endpoints
    Location: src/api/users.py - get_users() and get_user() methods
    Fix: Remove api_token from responses or require special permissions
    
    Current behavior: API tokens visible to all
    Expected behavior: API tokens should be protected
    """
    response = client.get('/api/users')
    
    data = response.get_json()
    users = data['users']
    
    # Test FAILS initially because API tokens are exposed
    for user in users:
        assert 'api_token' not in user or user['api_token'] is None, \
            "API tokens should not be exposed in public endpoints"


def test_sensitive_data_in_error_messages(client):
    """
    Vulnerability: Verbose error messages expose system information
    Location: Multiple locations with error handling
    Fix: Return generic error messages, log details server-side
    
    Current behavior: Detailed errors with file paths and queries
    Expected behavior: Generic error messages only
    """
    # Trigger an error
    response = client.get('/api/files/download?file=nonexistent.txt')
    
    if response.status_code >= 400:
        data = response.get_json()
        
        # Test FAILS if error exposes system paths
        error_str = str(data)
        
        # Should not expose full file paths
        assert not any(path_indicator in error_str.lower() 
                      for path_indicator in ['c:\\', '/home/', '/var/', '\\users\\', 'bubbash']), \
            "Error messages should not expose system file paths"
        
        # Should not expose database queries
        assert 'SELECT' not in error_str and 'FROM' not in error_str, \
            "Error messages should not expose SQL queries"


def test_environment_variables_exposure(client):
    """
    Vulnerability: Environment variables exposed in system info
    Location: src/utils/backup.py - system_info() method
    Fix: Remove or restrict access to this endpoint
    
    Current behavior: All environment variables exposed
    Expected behavior: Sensitive system info should not be accessible
    """
    response = client.get('/api/system/info')
    
    # This endpoint should require authentication at minimum
    # Test FAILS if endpoint is accessible and exposes sensitive data
    if response.status_code == 200:
        data = response.get_json()
        
        # Should not expose environment variables
        assert 'env_vars' not in data, \
            "Environment variables should not be exposed"
        
        # Should not expose secret keys
        assert 'secret_key' not in data or data['secret_key'] is None, \
            "Secret keys should not be exposed"
        
        assert 'api_key' not in data or data['api_key'] is None, \
            "API keys should not be exposed"
    else:
        # Endpoint should be protected
        assert response.status_code in [401, 403], \
            "System info endpoint should require authentication"


def test_debug_mode_disabled(client):
    """
    Vulnerability: Debug mode enabled in production
    Location: src/app.py - Flask app configuration
    Fix: Disable debug mode in production
    
    Current behavior: Debug mode enabled
    Expected behavior: Debug mode should be off
    """
    from config import settings
    
    # Test FAILS initially because DEBUG is True
    assert settings.DEBUG == False, \
        "Debug mode should be disabled in production"


def test_verbose_404_errors(client):
    """
    Vulnerability: 404 errors expose request details
    Location: src/app.py - not_found error handler
    Fix: Return minimal information in error responses
    
    Current behavior: Full request details in 404 response
    Expected behavior: Generic 404 message only
    """
    response = client.get('/nonexistent/endpoint')
    
    assert response.status_code == 404
    data = response.get_json()
    
    # Test FAILS if response contains sensitive info
    assert 'headers' not in data, \
        "404 responses should not include request headers"
    
    # Basic path is OK, but shouldn't include query parameters or headers
    data_str = str(data).lower()
    assert 'authorization' not in data_str, \
        "Error responses should not expose authorization headers"


def test_stack_traces_not_exposed(client):
    """
    Vulnerability: Stack traces exposed in error responses
    Location: src/app.py - internal_error error handler
    Fix: Log errors server-side, return generic message to client
    
    Current behavior: Detailed error info including type
    Expected behavior: Generic error message
    """
    # This test checks that error handlers don't expose too much
    # We can't easily trigger a 500 error, so we check the handler implementation
    
    # Attempt to trigger an error via malformed request
    response = client.post('/api/posts', 
                          json={'title': 'Test'},
                          headers={'Content-Type': 'application/json'})
    
    # If we get an error response, check it doesn't expose internals
    if response.status_code >= 500:
        data = response.get_json()
        
        # Should not expose exception types
        assert 'type' not in data or data['type'] is None, \
            "Error responses should not expose exception types"


def test_database_path_not_exposed(client):
    """
    Vulnerability: Database paths exposed in configuration
    Location: src/utils/backup.py - system_info() method
    Fix: Don't expose internal paths
    
    Current behavior: Full database path visible
    Expected behavior: Internal paths should be hidden
    """
    response = client.get('/api/system/info')
    
    if response.status_code == 200:
        data = response.get_json()
        
        # Test FAILS if database path is exposed
        assert 'db_path' not in data or data['db_path'] is None, \
            "Database path should not be exposed"


def test_sql_query_not_in_error_response(client):
    """
    Vulnerability: SQL queries exposed in error messages
    Location: src/api/posts.py - search_posts() error handler
    Fix: Don't include query in error response
    
    Current behavior: Failed queries shown in errors
    Expected behavior: Generic error without query details
    """
    # Trigger a SQL error
    response = client.get('/api/posts/search?q=' + 'A' * 10000)
    
    if response.status_code >= 400:
        data = response.get_json()
        
        # Test FAILS if query is in the response
        assert 'query' not in data or len(data.get('query', '')) == 0, \
            "Error responses should not include the original query"


def test_user_enumeration_prevention(client):
    """
    Vulnerability: Different responses allow user enumeration
    Location: src/auth/login.py - login_user() method
    Fix: Return same error for invalid username and invalid password
    
    Current behavior: May leak whether username exists
    Expected behavior: Generic "invalid credentials" message
    """
    # Try with non-existent user
    response1 = client.post('/api/login', json={
        'username': 'nonexistentuser12345',
        'password': 'password'
    })
    
    # Try with existing user but wrong password
    response2 = client.post('/api/login', json={
        'username': 'admin',
        'password': 'wrongpassword'
    })
    
    # Both should return same status code
    assert response1.status_code == response2.status_code, \
        "Login errors should not allow user enumeration"
    
    # Both should have similar error messages
    data1 = response1.get_json()
    data2 = response2.get_json()
    
    error1 = data1.get('error', '').lower()
    error2 = data2.get('error', '').lower()
    
    # Messages should be generic and similar
    assert 'username' not in error1 and 'username' not in error2, \
        "Error messages should not mention username specifically"
