"""File handling utilities with improved security."""
import os
from flask import Blueprint, request, jsonify, send_file
from werkzeug.utils import secure_filename
from config import settings

file_bp = Blueprint('files', __name__)


def get_upload_path():
    """Get the upload directory path."""
    upload_dir = settings.UPLOAD_FOLDER
    if not os.path.exists(upload_dir):
        os.makedirs(upload_dir)
    return upload_dir


def _safe_path(upload_dir: str, filename: str) -> str:
    """Return a safe absolute path inside the upload directory."""
    if not filename:
        raise ValueError("Filename is required")

    # Reject absolute paths and traversal patterns
    if os.path.isabs(filename) or '..' in filename.replace('\\', '/'):  # normalize slashes
        raise ValueError("Invalid filename")

    safe_name = secure_filename(filename)
    if not safe_name:
        raise ValueError("Invalid filename")

    path = os.path.abspath(os.path.join(upload_dir, safe_name))
    if not path.startswith(os.path.abspath(upload_dir) + os.sep):
        raise ValueError("Invalid filename")

    return path


@file_bp.route('/api/files/upload', methods=['POST'])
def upload_file():
    """Upload a file safely by sanitizing filenames and restricting the directory."""
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400

    file = request.files['file']
    filename = request.form.get('filename', file.filename)

    try:
        upload_dir = get_upload_path()
        filepath = _safe_path(upload_dir, filename)
        file.save(filepath)
        return jsonify({'success': True, 'filename': os.path.basename(filepath), 'path': filepath})
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    except Exception:
        return jsonify({'error': 'Unable to save file'}), 500


@file_bp.route('/api/files/download', methods=['GET'])
def download_file():
    """Download a file from the upload directory."""
    filename = request.args.get('file', '')
    upload_dir = get_upload_path()

    try:
        filepath = _safe_path(upload_dir, filename)
        return send_file(filepath, as_attachment=True)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    except FileNotFoundError:
        return jsonify({'error': 'File not found'}), 404
    except Exception:
        return jsonify({'error': 'Unable to download file'}), 500


@file_bp.route('/api/files/read', methods=['GET'])
def read_file():
    """Read a file from the upload directory."""
    filename = request.args.get('file', '')
    upload_dir = get_upload_path()

    try:
        filepath = _safe_path(upload_dir, filename)
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
        return jsonify({'content': content, 'file': os.path.basename(filepath)})
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    except FileNotFoundError:
        return jsonify({'error': 'File not found'}), 404
    except Exception:
        return jsonify({'error': 'Unable to read file'}), 500


@file_bp.route('/api/files/list', methods=['GET'])
def list_files():
    """List files within the upload directory only."""
    directory = request.args.get('dir', get_upload_path())
    upload_dir = get_upload_path()

    # Disallow listing outside of the upload directory
    if os.path.abspath(directory) != os.path.abspath(upload_dir):
        return jsonify({'error': 'Invalid directory'}), 400

    try:
        files = os.listdir(upload_dir)
        return jsonify({'directory': upload_dir, 'files': files})
    except Exception:
        return jsonify({'error': 'Unable to list files'}), 500


@file_bp.route('/api/files/delete', methods=['DELETE'])
def delete_file():
    """Delete a file within the upload directory only."""
    filename = request.args.get('file', '')
    upload_dir = get_upload_path()

    try:
        filepath = _safe_path(upload_dir, filename)
        os.remove(filepath)
        return jsonify({'success': True, 'message': f'File {os.path.basename(filepath)} deleted'})
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    except FileNotFoundError:
        return jsonify({'error': 'File not found'}), 404
    except Exception:
        return jsonify({'error': 'Unable to delete file'}), 500
