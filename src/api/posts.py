"""Blog posts API with improved security."""
from flask import Blueprint, request, jsonify, render_template_string, session
from markupsafe import escape
from src.database.db import db
from src.auth.login import require_login, require_admin

posts_bp = Blueprint('posts', __name__)


@posts_bp.route('/api/posts', methods=['GET'])
def get_posts():
    """Get all blog posts."""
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
    """Get a specific post."""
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
    """Create a new post (requires authentication)."""
    data = request.get_json() or {}
    title = data.get('title', '')
    content = data.get('content', '')
    author_id = session.get('user_id')

    post_id = db.create_post(title, content, author_id)

    return jsonify({'success': True, 'post_id': post_id}), 201


@posts_bp.route('/api/posts/search', methods=['GET'])
def search_posts():
    """Search posts safely."""
    search_term = request.args.get('q', '')

    try:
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
        return jsonify({'error': 'Search failed'}), 500


@posts_bp.route('/posts/<int:post_id>/view', methods=['GET'])
def view_post(post_id):
    """Render a post with escaping to prevent XSS."""
    post = db.get_post_by_id(post_id)

    if not post:
        return "Post not found", 404

    title = escape(post[1])
    content = escape(post[2])

    template = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>{title}</title>
    </head>
    <body>
        <h1>{title}</h1>
        <div>
            {content}
        </div>
        <p><small>Posted by User #{post[3]}</small></p>
    </body>
    </html>
    """
    return render_template_string(template)


@posts_bp.route('/api/posts/<int:post_id>', methods=['DELETE'])
@require_login
def delete_post(post_id):
    """Delete a post only if the requester is the owner or an admin."""
    post = db.get_post_by_id(post_id)

    if not post:
        return jsonify({'error': 'Post not found'}), 404

    user_id = session.get('user_id')
    requesting_user = db.get_user_by_id(user_id)

    if not requesting_user:
        return jsonify({'error': 'Authentication required'}), 401

    is_admin = bool(requesting_user[4])
    if post[3] != user_id and not is_admin:
        return jsonify({'error': 'Forbidden'}), 403

    conn = db.get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM posts WHERE id = ?", (post_id,))
    conn.commit()
    conn.close()

    return jsonify({'success': True, 'message': 'Post deleted'})
