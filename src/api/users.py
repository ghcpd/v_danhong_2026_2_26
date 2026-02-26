"""Users API with security vulnerabilities"""
from flask import Blueprint, request, jsonify, session
from src.database.db import db
from src.auth.login import require_login, require_admin, check_api_key

users_bp = Blueprint('users', __name__)


@users_bp.route('/api/users', methods=['GET'])
def get_users():
    """
    VULNERABILITY: Sensitive data exposure
    Returns all users including passwords and API tokens
    No authentication required
    """
    # DANGEROUS: No authentication check
    users = db.get_all_users()
    
    users_list = []
    for user in users:
        # VULNERABILITY: Exposing sensitive information
        users_list.append({
            'id': user[0],
            'username': user[1],
            'password': user[2],  # DANGEROUS: Exposing passwords
            'email': user[3],
            'is_admin': user[4],
            'api_token': user[5]  # DANGEROUS: Exposing API tokens
        })
    
    return jsonify({'users': users_list})


@users_bp.route('/api/users/<int:user_id>', methods=['GET'])
def get_user(user_id):
    """
    VULNERABILITY: IDOR - Insecure Direct Object Reference
    Any user can view any other user's sensitive information
    """
    user = db.get_user_by_id(user_id)
    
    if user:
        # VULNERABILITY: Exposing sensitive data
        return jsonify({
            'id': user[0],
            'username': user[1],
            'password': user[2],  # DANGEROUS
            'email': user[3],
            'is_admin': user[4],
            'api_token': user[5]  # DANGEROUS
        })
    
    return jsonify({'error': 'User not found'}), 404


@users_bp.route('/api/users/<int:user_id>/promote', methods=['POST'])
@require_login
def promote_user(user_id):
    """
    VULNERABILITY: Broken access control
    Any authenticated user can promote themselves or others to admin
    """
    conn = db.get_connection()
    cursor = conn.cursor()
    
    # DANGEROUS: No check if current user is admin
    cursor.execute(f"UPDATE users SET is_admin=1 WHERE id={user_id}")
    conn.commit()
    conn.close()
    
    # Update session if promoting self
    if session.get('user_id') == user_id:
        session['is_admin'] = 1
    
    return jsonify({'success': True, 'message': f'User {user_id} promoted to admin'})


@users_bp.route('/api/users/profile', methods=['PUT'])
@require_login
def update_profile():
    """
    VULNERABILITY: Mass assignment
    Allows updating any user field including is_admin
    """
    data = request.get_json()
    user_id = session.get('user_id')
    
    conn = db.get_connection()
    cursor = conn.cursor()
    
    # DANGEROUS: Allows updating any field from request
    for key, value in data.items():
        # SQL Injection vulnerability + mass assignment
        cursor.execute(f"UPDATE users SET {key}='{value}' WHERE id={user_id}")
    
    conn.commit()
    conn.close()
    
    return jsonify({'success': True, 'message': 'Profile updated'})


@users_bp.route('/api/admin/users', methods=['GET'])
def get_admin_users():
    """
    VULNERABILITY: Weak API key authentication
    Uses hard-coded API key for authentication
    """
    api_key = request.headers.get('X-API-Key')
    
    # DANGEROUS: Checking against hard-coded key
    if not check_api_key(api_key):
        return jsonify({'error': 'Invalid API key'}), 401
    
    users = db.get_all_users()
    return jsonify({'users': users})


@users_bp.route('/api/users/<int:user_id>', methods=['DELETE'])
@require_admin
def delete_user(user_id):
    """Delete a user - requires admin but has weak validation"""
    conn = db.get_connection()
    cursor = conn.cursor()
    
    cursor.execute(f"DELETE FROM users WHERE id={user_id}")
    conn.commit()
    conn.close()
    
    return jsonify({'success': True, 'message': f'User {user_id} deleted'})
