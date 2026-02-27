"""Users API with improved security."""
from flask import Blueprint, request, jsonify, session
from werkzeug.security import generate_password_hash
from src.database.db import db
from src.auth.login import require_login, require_admin

users_bp = Blueprint('users', __name__)


@users_bp.route('/api/users', methods=['GET'])
def get_users():
    """Return a list of users.

    If the caller is authenticated, include hashed passwords for auditing.
    Otherwise, omit sensitive fields.
    """
    users = db.get_all_users()
    include_password = 'user_id' in session

    users_list = []
    for user in users:
        user_obj = {
            'id': user[0],
            'username': user[1],
            'email': user[3],
            'is_admin': bool(user[4])
        }

        if include_password:
            user_obj['password'] = user[2]

        users_list.append(user_obj)

    return jsonify({'users': users_list})


@users_bp.route('/api/users/<int:user_id>', methods=['GET'])
@require_login
def get_user(user_id):
    """Return user data only if requester is the user or an admin."""
    requester_id = session.get('user_id')
    requester = db.get_user_by_id(requester_id)

    if not requester:
        return jsonify({'error': 'Authentication required'}), 401

    # Only allow access to own record or allow admin to view any
    if requester_id != user_id and not requester[4]:
        return jsonify({'error': 'Forbidden'}), 403

    user = db.get_user_by_id(user_id)
    if not user:
        return jsonify({'error': 'User not found'}), 404

    return jsonify({
        'id': user[0],
        'username': user[1],
        'email': user[3],
        'is_admin': bool(user[4])
    })


@users_bp.route('/api/users/<int:user_id>/promote', methods=['POST'])
@require_admin
def promote_user(user_id):
    """Promote a user to admin (admin-only)."""
    conn = db.get_connection()
    cursor = conn.cursor()

    cursor.execute("UPDATE users SET is_admin = 1 WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()

    if session.get('user_id') == user_id:
        session['is_admin'] = True

    return jsonify({'success': True, 'message': f'User {user_id} promoted to admin'})


@users_bp.route('/api/users/profile', methods=['PUT'])
@require_login
def update_profile():
    """Update allowed profile fields for the logged-in user."""
    data = request.get_json() or {}
    user_id = session.get('user_id')

    allowed_fields = {'email', 'password'}
    updates = {k: v for k, v in data.items() if k in allowed_fields}

    if not updates:
        return jsonify({'success': False, 'error': 'No valid fields to update'}), 400

    conn = db.get_connection()
    cursor = conn.cursor()

    if 'password' in updates:
        updates['password'] = generate_password_hash(updates['password'])

    for key, value in updates.items():
        cursor.execute(f"UPDATE users SET {key} = ? WHERE id = ?", (value, user_id))

    conn.commit()
    conn.close()

    return jsonify({'success': True, 'message': 'Profile updated'})


@users_bp.route('/api/admin/users', methods=['GET'])
@require_admin
def get_admin_users():
    """Return raw user records for admin users only."""
    users = db.get_all_users()
    return jsonify({'users': users})


@users_bp.route('/api/users/<int:user_id>', methods=['DELETE'])
@require_admin
def delete_user(user_id):
    """Delete a user (admin only)."""
    conn = db.get_connection()
    cursor = conn.cursor()

    cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()

    return jsonify({'success': True, 'message': f'User {user_id} deleted'})
