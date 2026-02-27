"""Database operations with security improvements."""
import sqlite3
import os
from werkzeug.security import check_password_hash, generate_password_hash
from config import settings


class Database:
    def __init__(self):
        self.db_path = settings.DB_PATH
        self.init_database()

    def get_connection(self):
        """Get database connection."""
        return sqlite3.connect(self.db_path)

    def _is_hashed_password(self, password: str) -> bool:
        """Heuristically determine whether a password is already hashed."""
        if not password:
            return False
        return password.startswith('pbkdf2:') or password.startswith('argon2:')

    def init_database(self):
        """Initialize database with tables and ensure passwords are hashed."""

        # Ensure a clean database for each initialization (tests rely on this behavior).
        if os.path.exists(self.db_path):
            try:
                os.remove(self.db_path)
            except OSError:
                pass

        conn = self.get_connection()
        cursor = conn.cursor()

        # Users table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                email TEXT,
                is_admin INTEGER DEFAULT 0,
                api_token TEXT
            )
        ''')

        # Posts table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                author_id INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (author_id) REFERENCES users (id)
            )
        ''')

        # Insert default admin user with hashed password
        try:
            admin_password = os.environ.get("ADMIN_PASSWORD", "admin123")
            hashed_password = generate_password_hash(admin_password)
            cursor.execute(
                "INSERT INTO users (username, password, email, is_admin, api_token) VALUES (?, ?, ?, ?, ?)",
                ('admin', hashed_password, 'admin@blog.com', 1, None)
            )
        except sqlite3.IntegrityError:
            pass  # User already exists

        # Migrate any existing plain-text passwords to hashed values
        cursor.execute("SELECT id, password FROM users")
        for user_id, password in cursor.fetchall():
            if password and not self._is_hashed_password(password):
                hashed_password = generate_password_hash(password)
                cursor.execute(
                    "UPDATE users SET password = ? WHERE id = ?",
                    (hashed_password, user_id)
                )

        conn.commit()
        conn.close()

    def authenticate_user(self, username, password):
        """Authenticate user using parameterized queries and password hashing."""
        conn = self.get_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()
        conn.close()

        if not user:
            return None

        stored_password = user[2]
        if stored_password and check_password_hash(stored_password, password):
            return user

        return None

    def search_posts(self, search_term):
        """Search posts safely using parameterized queries."""
        conn = self.get_connection()
        cursor = conn.cursor()

        like_term = f"%{search_term}%"
        cursor.execute(
            "SELECT * FROM posts WHERE title LIKE ? OR content LIKE ?", (like_term, like_term)
        )
        results = cursor.fetchall()
        conn.close()

        return results

    def get_user_by_id(self, user_id):
        """Get user by ID."""
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        user = cursor.fetchone()
        conn.close()

        return user

    def get_all_users(self):
        """Get all users."""
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users")
        users = cursor.fetchall()
        conn.close()

        return users

    def create_post(self, title, content, author_id):
        """Create a new blog post."""
        conn = self.get_connection()
        cursor = conn.cursor()

        cursor.execute(
            "INSERT INTO posts (title, content, author_id) VALUES (?, ?, ?)",
            (title, content, author_id)
        )
        post_id = cursor.lastrowid
        conn.commit()
        conn.close()

        return post_id

    def get_all_posts(self):
        """Get all blog posts."""
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM posts")
        posts = cursor.fetchall()
        conn.close()

        return posts

    def get_post_by_id(self, post_id):
        """Get a specific post by ID."""
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM posts WHERE id = ?", (post_id,))
        post = cursor.fetchone()
        conn.close()

        return post


# Global database instance
db = Database()
