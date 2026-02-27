"""Backup utilities with improved security."""
import os
import re
import subprocess
from flask import Blueprint, request, jsonify
from werkzeug.utils import secure_filename
from config import settings

backup_bp = Blueprint('backup', __name__)


def _safe_filename(name: str) -> str:
    """Return a secure filename or raise ValueError."""
    if not name:
        raise ValueError("Filename is required")

    # Reject unsafe patterns, only allow a subset of characters
    if not re.match(r'^[A-Za-z0-9_.-]+$', name):
        raise ValueError("Invalid filename")

    return secure_filename(name)


def _safe_path(base_dir: str, filename: str) -> str:
    """Return a normalized absolute path inside base_dir."""
    filename = _safe_filename(filename)
    path = os.path.abspath(os.path.join(base_dir, filename))
    if not path.startswith(os.path.abspath(base_dir) + os.sep):
        raise ValueError("Invalid path")
    return path


@backup_bp.route('/api/backup/create', methods=['POST'])
def create_backup():
    """Create a backup file safely without shell execution."""
    data = request.get_json() or {}
    backup_name = data.get('name', 'backup')

    try:
        safe_name = _safe_filename(backup_name)
        backup_dir = os.path.join(os.getcwd(), 'backups')
        os.makedirs(backup_dir, exist_ok=True)
        backup_path = os.path.join(backup_dir, f"{safe_name}.txt")

        with open(backup_path, 'w', encoding='utf-8') as f:
            f.write(f"Creating backup: {safe_name}\n")

        return jsonify({
            'success': True,
            'message': f'Backup {safe_name} created',
            'output': ''
        })
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    except Exception as e:
        return jsonify({'error': 'Unable to create backup'}), 500


@backup_bp.route('/api/backup/restore', methods=['POST'])
def restore_backup():
    """Restore a backup file safely."""
    data = request.get_json() or {}
    backup_file = data.get('file', '')

    try:
        backup_dir = os.path.join(os.getcwd(), 'backups')
        file_path = _safe_path(backup_dir, backup_file)

        with open(file_path, 'r', encoding='utf-8') as f:
            content = f.read()

        return jsonify({'success': True, 'content': content})
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    except FileNotFoundError:
        return jsonify({'error': 'Backup file not found'}), 404
    except Exception:
        return jsonify({'error': 'Unable to restore backup'}), 500


@backup_bp.route('/api/system/ping', methods=['GET'])
def ping_host():
    """Ping a host with input validation to prevent injection."""
    host = request.args.get('host', 'localhost')

    # Allow only basic hostname/IP characters
    if not re.match(r'^[A-Za-z0-9.\-]+$', host):
        return jsonify({'error': 'Invalid host'}), 400

    try:
        result = subprocess.run(['ping', '-n', '2', host], capture_output=True, text=True, timeout=5)
        return jsonify({
            'success': True,
            'host': host,
            'output': result.stdout,
            'stderr': result.stderr
        })
    except subprocess.TimeoutExpired:
        return jsonify({'error': 'Ping timeout'}), 500
    except Exception:
        return jsonify({'error': 'Unable to ping host'}), 500


@backup_bp.route('/api/system/info', methods=['GET'])
def system_info():
    """Return limited system info without exposing secrets."""
    return jsonify({
        'status': 'ok',
        'current_dir': os.getcwd()
    })
