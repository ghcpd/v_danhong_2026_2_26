"""File handling utilities with security vulnerabilities"""
import os
from flask import Blueprint, request, jsonify, send_file
from config import settings

file_bp = Blueprint('files', __name__)


def get_upload_path():
    """Get the upload directory path"""
    upload_dir = settings.UPLOAD_FOLDER
    if not os.path.exists(upload_dir):
        os.makedirs(upload_dir)
    return upload_dir


@file_bp.route('/api/files/upload', methods=['POST'])
def upload_file():
    """
    VULNERABILITY: Path traversal - no validation of filename
    Allows writing files anywhere on the system
    """
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400
    
    file = request.files['file']
    filename = request.form.get('filename', file.filename)
    
    # DANGEROUS: No sanitization of filename
    # Allows path traversal like "../../../etc/passwd"
    upload_dir = get_upload_path()
    filepath = os.path.join(upload_dir, filename)
    
    file.save(filepath)
    
    return jsonify({
        'success': True,
        'filename': filename,
        'path': filepath
    })


@file_bp.route('/api/files/download', methods=['GET'])
def download_file():
    """
    VULNERABILITY: Path traversal in file download
    Allows reading arbitrary files from the system
    """
    filename = request.args.get('file', '')
    
    # DANGEROUS: No validation of file path
    # Allows reading any file like "../../../../etc/passwd"
    upload_dir = get_upload_path()
    filepath = os.path.join(upload_dir, filename)
    
    try:
        return send_file(filepath, as_attachment=True)
    except Exception as e:
        # VULNERABILITY: Verbose error messages
        return jsonify({'error': str(e), 'path': filepath}), 500


@file_bp.route('/api/files/read', methods=['GET'])
def read_file():
    """
    VULNERABILITY: Arbitrary file read
    """
    filename = request.args.get('file', '')
    
    # DANGEROUS: Direct file read without validation
    upload_dir = get_upload_path()
    filepath = os.path.join(upload_dir, filename)
    
    try:
        with open(filepath, 'r') as f:
            content = f.read()
        return jsonify({'content': content, 'file': filename})
    except Exception as e:
        # VULNERABILITY: Exposes file system structure
        return jsonify({
            'error': str(e),
            'path': filepath,
            'exists': os.path.exists(filepath)
        }), 500


@file_bp.route('/api/files/list', methods=['GET'])
def list_files():
    """
    VULNERABILITY: Directory traversal
    Allows listing arbitrary directories
    """
    directory = request.args.get('dir', get_upload_path())
    
    try:
        # DANGEROUS: No validation of directory path
        files = os.listdir(directory)
        return jsonify({
            'directory': directory,
            'files': files
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@file_bp.route('/api/files/delete', methods=['DELETE'])
def delete_file():
    """
    VULNERABILITY: Path traversal + no access control
    Allows deleting arbitrary files
    """
    filename = request.args.get('file', '')
    
    # DANGEROUS: No validation or access control
    upload_dir = get_upload_path()
    filepath = os.path.join(upload_dir, filename)
    
    try:
        os.remove(filepath)
        return jsonify({'success': True, 'message': f'File {filename} deleted'})
    except Exception as e:
        return jsonify({'error': str(e), 'path': filepath}), 500
