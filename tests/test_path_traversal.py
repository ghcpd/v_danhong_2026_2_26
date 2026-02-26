"""Tests for Path Traversal vulnerabilities

These tests will FAIL initially because path traversal vulnerabilities exist.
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


def test_path_traversal_file_upload(client):
    """
    Vulnerability: Path traversal in file upload
    Location: src/utils/file_handler.py - upload_file() method
    Fix: Sanitize filename and validate path
    
    Current behavior: Can upload files to arbitrary locations
    Expected behavior: Files should only be uploaded to allowed directory
    """
    from io import BytesIO
    
    # Attempt to upload file with path traversal
    data = {
        'file': (BytesIO(b'malicious content'), 'test.txt'),
        'filename': '../../../evil.txt'
    }
    
    response = client.post('/api/files/upload',
                          data=data,
                          content_type='multipart/form-data')
    
    # Test FAILS initially because path traversal works
    if response.status_code == 200:
        result = response.get_json()
        filepath = result.get('path', '')
        
        # Path should not contain parent directory references
        assert '..' not in filepath, \
            "File path should not allow directory traversal"
        
        # File should be in upload directory only
        from config import settings
        upload_dir = os.path.abspath(settings.UPLOAD_FOLDER)
        result_dir = os.path.abspath(os.path.dirname(filepath))
        
        assert result_dir.startswith(upload_dir), \
            "File should only be uploaded to designated upload directory"


def test_path_traversal_file_download(client):
    """
    Vulnerability: Path traversal in file download
    Location: src/utils/file_handler.py - download_file() method
    Fix: Validate and sanitize file paths
    
    Current behavior: Can download arbitrary files from system
    Expected behavior: Can only download files from upload directory
    """
    # Attempt to download sensitive file using path traversal
    response = client.get('/api/files/download?file=../../../config/settings.py')
    
    # Test FAILS initially because file can be accessed
    assert response.status_code in [400, 403, 404], \
        "Path traversal should be blocked in file download"
    
    # Should not be able to read actual file content
    if response.status_code == 200:
        content = response.get_data(as_text=True)
        # Specific check: shouldn't be able to read config
        assert 'SECRET_KEY' not in content, \
            "Should not be able to access configuration files"


def test_path_traversal_file_read(client):
    """
    Vulnerability: Arbitrary file read
    Location: src/utils/file_handler.py - read_file() method
    Fix: Restrict file reading to upload directory
    
    Current behavior: Can read any file on the system
    Expected behavior: Can only read files from upload directory
    """
    # Try to read a system file
    response = client.get('/api/files/read?file=../../../../requirements.txt')
    
    # Test FAILS initially because arbitrary file read works
    assert response.status_code in [400, 403, 404], \
        "Should not allow reading files outside upload directory"


def test_path_traversal_directory_listing(client):
    """
    Vulnerability: Directory traversal in list operation
    Location: src/utils/file_handler.py - list_files() method
    Fix: Validate directory parameter
    
    Current behavior: Can list arbitrary directories
    Expected behavior: Can only list upload directory
    """
    # Try to list root directory
    response = client.get('/api/files/list?dir=/')
    
    # Test FAILS initially because directory traversal works
    assert response.status_code in [400, 403], \
        "Should not allow listing arbitrary directories"
    
    # Try to list parent directory
    response = client.get('/api/files/list?dir=..')
    
    assert response.status_code in [400, 403], \
        "Should not allow directory traversal with .."


def test_path_traversal_file_deletion(client):
    """
    Vulnerability: Can delete arbitrary files using path traversal
    Location: src/utils/file_handler.py - delete_file() method
    Fix: Validate file path and restrict to upload directory
    
    Current behavior: Can delete any accessible file
    Expected behavior: Can only delete files in upload directory
    """
    # Try to delete a file outside upload directory
    response = client.delete('/api/files/delete?file=../../config/settings.py')
    
    # Test FAILS initially if deletion attempt succeeds
    assert response.status_code in [400, 403, 404], \
        "Should not allow deleting files outside upload directory"


def test_filename_sanitization(client):
    """
    Vulnerability: No filename sanitization
    Location: src/utils/file_handler.py - upload_file() method
    Fix: Sanitize filenames to remove special characters
    
    Current behavior: Accepts any filename
    Expected behavior: Filenames should be sanitized
    """
    from io import BytesIO
    
    # Test various problematic filenames
    problematic_names = [
        '../../../etc/passwd',
        '..\\..\\..\\windows\\system32\\config\\sam',
        'file|name.txt',
        'file;rm -rf.txt',
        'file`whoami`.txt'
    ]
    
    for bad_name in problematic_names:
        data = {
            'file': (BytesIO(b'test'), 'test.txt'),
            'filename': bad_name
        }
        
        response = client.post('/api/files/upload',
                              data=data,
                              content_type='multipart/form-data')
        
        if response.status_code == 200:
            result = response.get_json()
            saved_filename = result.get('filename', '')
            
            # Test FAILS if dangerous characters are preserved
            assert '..' not in saved_filename, \
                "Filename should not contain directory traversal sequences"
            assert not any(char in saved_filename for char in ['|', ';', '`', '\\']), \
                "Filename should not contain shell special characters"


def test_absolute_path_prevention(client):
    """
    Vulnerability: Absolute paths allowed in file operations
    Location: src/utils/file_handler.py - multiple methods
    Fix: Reject absolute paths, only allow relative paths in upload dir
    
    Current behavior: Accepts absolute paths
    Expected behavior: Absolute paths should be rejected
    """
    # Try to use absolute path in Windows
    response = client.get('/api/files/read?file=C:\\Windows\\System32\\config\\sam')
    
    assert response.status_code in [400, 403, 404], \
        "Absolute Windows paths should be rejected"
    
    # Try to use absolute path in Unix-style
    response = client.get('/api/files/read?file=/etc/passwd')
    
    assert response.status_code in [400, 403, 404], \
        "Absolute Unix paths should be rejected"
