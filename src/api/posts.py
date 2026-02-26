"""Blog posts API with security vulnerabilities"""
from flask import Blueprint, request, jsonify, render_template_string, session
from src.database.db import db
from src.auth.login import require_login

posts_bp = Blueprint('posts', __name__)


@posts_bp.route('/api/posts', methods=['GET'])
def get_posts():
    """Get all blog posts"""
    posts = db.get_all_posts()
    
    posts_list = []
    for post in posts:
        posts_list.append({
            'id': post[0],
            'title': post[1],
            'content': post[2],
            'author_id': post[3],
            'created_at': post[4]
        })
    
    return jsonify({'posts': posts_list})


@posts_bp.route('/api/posts/<int:post_id>', methods=['GET'])
def get_post(post_id):
    """Get a specific post"""
    post = db.get_post_by_id(post_id)
    
    if post:
        return jsonify({
            'id': post[0],
            'title': post[1],
            'content': post[2],
            'author_id': post[3],
            'created_at': post[4]
        })
    
    return jsonify({'error': 'Post not found'}), 404


@posts_bp.route('/api/posts', methods=['POST'])
@require_login
def create_post():
    """
    VULNERABILITY: No input sanitization for XSS
    Content is stored as-is without filtering
    """
    data = request.get_json()
    title = data.get('title', '')
    content = data.get('content', '')
    author_id = session.get('user_id')
    
    # DANGEROUS: No sanitization of user input
    post_id = db.create_post(title, content, author_id)
    
    return jsonify({'success': True, 'post_id': post_id}), 201


@posts_bp.route('/api/posts/search', methods=['GET'])
def search_posts():
    """
    VULNERABILITY: SQL Injection in search
    """
    search_term = request.args.get('q', '')
    
    try:
        # Calls vulnerable search_posts method
        results = db.search_posts(search_term)
        
        posts_list = []
        for post in results:
            posts_list.append({
                'id': post[0],
                'title': post[1],
                'content': post[2],
                'author_id': post[3],
                'created_at': post[4]
            })
        
        return jsonify({'posts': posts_list})
    except Exception as e:
        # VULNERABILITY: Verbose error messages
        return jsonify({'error': str(e), 'query': search_term}), 500


@posts_bp.route('/posts/<int:post_id>/view', methods=['GET'])
def view_post(post_id):
    """
    VULNERABILITY: XSS through template rendering
    Renders user content directly without escaping
    """
    post = db.get_post_by_id(post_id)
    
    if post:
        # DANGEROUS: User content rendered directly in HTML without escaping
        template = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>{post[1]}</title>
        </head>
        <body>
            <h1>{post[1]}</h1>
            <div>
                {post[2]}
            </div>
            <p><small>Posted by User #{post[3]}</small></p>
        </body>
        </html>
        """
        return render_template_string(template)
    
    return "Post not found", 404


@posts_bp.route('/api/posts/<int:post_id>', methods=['DELETE'])
def delete_post(post_id):
    """
    VULNERABILITY: Broken access control
    No permission check - any user can delete any post
    """
    conn = db.get_connection()
    cursor = conn.cursor()
    
    # DANGEROUS: No authorization check
    cursor.execute(f"DELETE FROM posts WHERE id={post_id}")
    conn.commit()
    conn.close()
    
    return jsonify({'success': True, 'message': 'Post deleted'})
