"""Tests for Command Injection vulnerabilities

These tests will FAIL initially because command injection vulnerabilities exist.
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


def test_command_injection_in_backup(client):
    """
    Vulnerability: Command injection in backup creation
    Location: src/utils/backup.py - create_backup() method
    Fix: Use subprocess with argument list instead of shell=True
    
    Current behavior: User input executed in shell
    Expected behavior: Input should be sanitized or use safe subprocess call
    """
    # Attempt command injection
    payload = "test; echo 'INJECTED' > injected.txt"
    
    response = client.post('/api/backup/create', json={
        'name': payload
    })
    
    # Test FAILS initially because command injection works
    if response.status_code == 200:
        data = response.get_json()
        output = data.get('output', '')
        
        # Should not execute injected command
        assert 'INJECTED' not in output, \
            "Command injection should be prevented"


def test_command_injection_in_restore(client):
    """
    Vulnerability: Command injection in backup restore
    Location: src/utils/backup.py - restore_backup() method
    Fix: Validate input and avoid shell=True
    
    Current behavior: Can execute arbitrary commands
    Expected behavior: Only safe file operations allowed
    """
    # Attempt to inject command
    payload = "backup.txt; whoami"
    
    response = client.post('/api/backup/restore', json={
        'file': payload
    })
    
    # Test FAILS initially
    # Command injection should not reveal system username
    if response.status_code == 200:
        data = response.get_json()
        stderr = data.get('stderr', '')
        stdout = data.get('content', '')
        
        # Should not contain command execution results
        # This is a basic check - in reality output varies by system
        combined = (stderr + stdout).lower()
        assert not any(word in combined for word in ['administrator', 'root', 'user']), \
            "Command injection should not execute system commands"


def test_command_injection_in_export(client):
    """
    Vulnerability: Command injection in data export
    Location: src/utils/backup.py - export_data() method
    Fix: Sanitize filename and format parameters
    
    Current behavior: Can inject commands through parameters
    Expected behavior: Parameters should be validated
    """
    # Try to inject command through format parameter
    response = client.get('/api/backup/export?format=txt;echo+pwned&filename=test')
    
    # Test FAILS initially because injection might work
    if response.status_code == 200:
        data = response.get_json()
        output = data.get('output', '')
        
        assert 'pwned' not in output.lower(), \
            "Command injection through format parameter should be prevented"


def test_command_injection_in_ping(client):
    """
    Vulnerability: OS command injection in ping functionality
    Location: src/utils/backup.py - ping_host() method
    Fix: Validate hostname and use subprocess safely
    
    Current behavior: Can execute arbitrary commands
    Expected behavior: Only valid hostnames should be accepted
    """
    # Classic command injection payloads
    payloads = [
        'localhost; whoami',
        'localhost && dir',
        'localhost | echo injected',
        '127.0.0.1; cat /etc/passwd',
        '$(whoami)',
        '`whoami`'
    ]
    
    for payload in payloads:
        response = client.get(f'/api/system/ping?host={payload}')
        
        # Test FAILS if command injection succeeds
        if response.status_code == 200:
            data = response.get_json()
            output = data.get('output', '') + data.get('stderr', '')
            
            # Should not execute injected commands
            # Looking for evidence of command execution
            dangerous_patterns = ['injected', 'administrator', 'root', 'passwd']
            
            for pattern in dangerous_patterns:
                assert pattern not in output.lower(), \
                    f"Command injection with payload '{payload}' should be prevented"


def test_shell_metacharacter_filtering(client):
    """
    Vulnerability: No filtering of shell metacharacters
    Location: src/utils/backup.py - multiple methods
    Fix: Filter or reject inputs with shell metacharacters
    
    Current behavior: Shell metacharacters are processed
    Expected behavior: Dangerous characters should be rejected or escaped
    """
    dangerous_chars = [';', '|', '&', '$', '`', '>', '<', '\n']
    
    for char in dangerous_chars:
        payload = f"test{char}whoami"
        
        response = client.post('/api/backup/create', json={
            'name': payload
        })
        
        # Should either reject input or safely handle it
        # Test FAILS if command containing metacharacter is executed
        assert response.status_code in [200, 400], \
            "Should handle requests with shell metacharacters"
        
        if response.status_code == 200:
            data = response.get_json()
            # Verify metacharacter was escaped or command wasn't executed
            assert data.get('success') != True or char not in data.get('message', ''), \
                f"Shell metacharacter '{char}' should be sanitized"


def test_subprocess_shell_false(client):
    """
    Vulnerability: subprocess called with shell=True
    Location: src/utils/backup.py - multiple methods
    Fix: Use shell=False and pass command as list
    
    This test verifies the fix is implemented correctly by checking that
    command injection attempts fail. The actual fix requires code changes.
    """
    # Try various injection techniques
    test_cases = [
        ('localhost & echo TEST &', 'TEST'),
        ('test$(echo VULNERABLE)', 'VULNERABLE'),
        ('file.txt; cat /etc/passwd', 'root:'),
    ]
    
    for payload, indicator in test_cases:
        # Test ping endpoint
        response = client.get(f'/api/system/ping?host={payload}')
        
        if response.status_code == 200:
            data = response.get_json()
            output = str(data.get('output', '')) + str(data.get('stderr', ''))
            
            # Test FAILS if injection indicator appears in output
            assert indicator not in output, \
                f"Injection indicator '{indicator}' found, shell=True still vulnerable"


def test_input_validation_exists(client):
    """
    Vulnerability: No input validation before command execution
    Location: src/utils/backup.py - multiple methods
    Fix: Implement input validation and whitelisting
    
    Current behavior: All input accepted
    Expected behavior: Invalid input should be rejected
    """
    # Invalid hostnames should be rejected
    invalid_hosts = [
        'not a hostname',
        '../../etc',
        'host;ls',
        ''
    ]
    
    for invalid_host in invalid_hosts:
        response = client.get(f'/api/system/ping?host={invalid_host}')
        
        # Should reject invalid input
        # Test FAILS if all inputs are accepted
        assert response.status_code in [400, 500] or \
               (response.status_code == 200 and 
                not response.get_json().get('success')), \
            f"Invalid host '{invalid_host}' should be rejected"
