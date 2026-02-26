"""Backup utilities with command injection vulnerabilities"""
import os
import subprocess
from flask import Blueprint, request, jsonify
from config import settings

backup_bp = Blueprint('backup', __name__)


@backup_bp.route('/api/backup/create', methods=['POST'])
def create_backup():
    """
    VULNERABILITY: Command injection
    User input passed directly to shell command
    """
    data = request.get_json()
    backup_name = data.get('name', 'backup')
    
    # DANGEROUS: User input concatenated into shell command
    # Allows injection like "backup; rm -rf /"
    command = f"echo 'Creating backup: {backup_name}' > backups/{backup_name}.txt"
    
    try:
        # VULNERABLE: shell=True with user input
        result = subprocess.run(command, shell=True, capture_output=True, text=True)
        return jsonify({
            'success': True,
            'message': f'Backup {backup_name} created',
            'output': result.stdout
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@backup_bp.route('/api/backup/restore', methods=['POST'])
def restore_backup():
    """
    VULNERABILITY: Command injection in restore operation
    """
    data = request.get_json()
    backup_file = data.get('file', '')
    
    # DANGEROUS: Command injection vulnerability
    command = f"cat backups/{backup_file}"
    
    try:
        result = subprocess.run(command, shell=True, capture_output=True, text=True)
        return jsonify({
            'success': True,
            'content': result.stdout,
            'stderr': result.stderr
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@backup_bp.route('/api/backup/export', methods=['GET'])
def export_data():
    """
    VULNERABILITY: Command injection via query parameter
    """
    format_type = request.args.get('format', 'txt')
    filename = request.args.get('filename', 'export')
    
    # DANGEROUS: User-controlled format in command
    command = f"sqlite3 {settings.DB_PATH} .dump > exports/{filename}.{format_type}"
    
    try:
        result = subprocess.run(command, shell=True, capture_output=True, text=True)
        return jsonify({
            'success': True,
            'message': f'Data exported to {filename}.{format_type}',
            'output': result.stdout
        })
    except Exception as e:
        return jsonify({'error': str(e), 'command': command}), 500


@backup_bp.route('/api/system/ping', methods=['GET'])
def ping_host():
    """
    VULNERABILITY: OS command injection
    User input passed directly to ping command
    """
    host = request.args.get('host', 'localhost')
    
    # DANGEROUS: Command injection through host parameter
    # Allows injection like "localhost; cat /etc/passwd"
    command = f"ping -n 2 {host}"
    
    try:
        result = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=5)
        return jsonify({
            'success': True,
            'host': host,
            'output': result.stdout,
            'stderr': result.stderr
        })
    except subprocess.TimeoutExpired:
        return jsonify({'error': 'Ping timeout'}), 500
    except Exception as e:
        return jsonify({'error': str(e), 'command': command}), 500


@backup_bp.route('/api/system/info', methods=['GET'])
def system_info():
    """
    VULNERABILITY: Information disclosure
    Exposes system configuration
    """
    # DANGEROUS: Exposing sensitive system information
    return jsonify({
        'python_path': subprocess.run('where python', shell=True, capture_output=True, text=True).stdout,
        'current_dir': os.getcwd(),
        'env_vars': dict(os.environ),  # DANGEROUS: Exposing environment variables
        'db_path': settings.DB_PATH,
        'secret_key': settings.SECRET_KEY,  # DANGEROUS: Exposing secret key
        'api_key': settings.API_KEY  # DANGEROUS: Exposing API key
    })
