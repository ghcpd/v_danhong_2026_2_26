"""Main Flask application with intentional security vulnerabilities"""
from flask import Flask, request, jsonify, session
from config import settings
from src.api.posts import posts_bp
from src.api.users import users_bp
from src.utils.file_handler import file_bp
from src.utils.backup import backup_bp
from src.auth.login import login_user, register_user
from src.database.db import db


app = Flask(__name__)

# VULNERABILITY: Weak secret key
app.config['SECRET_KEY'] = settings.SECRET_KEY
app.config['SESSION_COOKIE_HTTPONLY'] = False  # DANGEROUS
app.config['SESSION_COOKIE_SECURE'] = False  # DANGEROUS

# Register blueprints
app.register_blueprint(posts_bp)
app.register_blueprint(users_bp)
app.register_blueprint(file_bp)
app.register_blueprint(backup_bp)


@app.route('/')
def index():
    """Home page"""
    return '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>SecureBlog - Security Challenge</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; }
            .container { max-width: 800px; margin: 0 auto; }
            h1 { color: #333; }
            .endpoint { background: #f4f4f4; padding: 10px; margin: 10px 0; border-radius: 5px; }
            code { background: #e8e8e8; padding: 2px 5px; border-radius: 3px; }
        </style>
    </head>
    <body>
        <div class="container">
            <h1>🔓 SecureBlog - Security Challenge</h1>
            <p>Welcome to the SecureBlog Security Challenge! This application contains intentional security vulnerabilities.</p>
            
            <h2>Available Endpoints:</h2>
            
            <div class="endpoint">
                <strong>POST /api/login</strong> - User login
            </div>
            <div class="endpoint">
                <strong>POST /api/register</strong> - User registration
            </div>
            <div class="endpoint">
                <strong>GET /api/posts</strong> - Get all posts
            </div>
            <div class="endpoint">
                <strong>POST /api/posts</strong> - Create a post (auth required)
            </div>
            <div class="endpoint">
                <strong>GET /api/posts/search?q=term</strong> - Search posts
            </div>
            <div class="endpoint">
                <strong>GET /api/users</strong> - Get all users
            </div>
            <div class="endpoint">
                <strong>POST /api/users/&lt;id&gt;/promote</strong> - Promote user to admin
            </div>
            <div class="endpoint">
                <strong>POST /api/files/upload</strong> - Upload file
            </div>
            <div class="endpoint">
                <strong>GET /api/files/download?file=name</strong> - Download file
            </div>
            <div class="endpoint">
                <strong>GET /api/system/ping?host=localhost</strong> - Ping a host
            </div>
            
            <p><strong>Default Admin:</strong> username: <code>admin</code>, password: <code>admin123</code></p>
        </div>
    </body>
    </html>
    '''


@app.route('/api/login', methods=['POST'])
def login():
    """
    User login endpoint
    VULNERABILITY: Uses vulnerable authentication
    """
    data = request.get_json()
    username = data.get('username', '')
    password = data.get('password', '')
    
    result = login_user(username, password)
    
    if result['success']:
        return jsonify(result), 200
    else:
        return jsonify(result), 401


@app.route('/api/register', methods=['POST'])
def register():
    """
    User registration endpoint
    VULNERABILITY: Stores plain text passwords
    """
    data = request.get_json()
    username = data.get('username', '')
    password = data.get('password', '')
    email = data.get('email', '')
    
    result = register_user(username, password, email)
    
    if result['success']:
        return jsonify(result), 201
    else:
        return jsonify(result), 400


@app.route('/api/logout', methods=['POST'])
def logout():
    """Logout endpoint"""
    session.clear()
    return jsonify({'success': True, 'message': 'Logged out'})


@app.errorhandler(404)
def not_found(error):
    """
    VULNERABILITY: Information disclosure in error messages
    """
    return jsonify({
        'error': 'Not found',
        'path': request.path,
        'method': request.method,
        'headers': dict(request.headers)  # DANGEROUS: Exposing headers
    }), 404


@app.errorhandler(500)
def internal_error(error):
    """
    VULNERABILITY: Verbose error messages expose stack traces
    """
    return jsonify({
        'error': 'Internal server error',
        'message': str(error),
        'type': type(error).__name__,
        'path': request.path
    }), 500


if __name__ == '__main__':
    # Initialize database
    db.init_database()
    
    # VULNERABILITY: Debug mode enabled in production
    app.run(
        host=settings.HOST,
        port=settings.PORT,
        debug=settings.DEBUG  # DANGEROUS: Debug mode in production
    )
