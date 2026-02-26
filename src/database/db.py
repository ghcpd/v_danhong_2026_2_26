"""Database operations with intentional vulnerabilities"""
import sqlite3
import os
from config import settings


class Database:
    def __init__(self):
        self.db_path = settings.DB_PATH
        self.init_database()
    
    def get_connection(self):
        """Get database connection"""
        return sqlite3.connect(self.db_path)
    
    def init_database(self):
        """Initialize database with tables"""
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
        
        # Insert default admin user with plain text password
        try:
            cursor.execute(
                "INSERT INTO users (username, password, email, is_admin, api_token) VALUES (?, ?, ?, ?, ?)",
                ('admin', 'admin123', 'admin@blog.com', 1, settings.API_KEY)
            )
        except sqlite3.IntegrityError:
            pass  # User already exists
        
        conn.commit()
        conn.close()
    
    def authenticate_user(self, username, password):
        """
        VULNERABILITY: SQL Injection
        User input is directly concatenated into SQL query
        """
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # DANGEROUS: String concatenation allows SQL injection
        query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
        cursor.execute(query)
        user = cursor.fetchone()
        conn.close()
        
        return user
    
    def search_posts(self, search_term):
        """
        VULNERABILITY: SQL Injection in search functionality
        """
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # DANGEROUS: User input concatenated into LIKE clause
        query = f"SELECT * FROM posts WHERE title LIKE '%{search_term}%' OR content LIKE '%{search_term}%'"
        cursor.execute(query)
        results = cursor.fetchall()
        conn.close()
        
        return results
    
    def get_user_by_id(self, user_id):
        """Get user by ID - includes sensitive information"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # VULNERABILITY: Returns sensitive data including password and API token
        cursor.execute(f"SELECT * FROM users WHERE id={user_id}")
        user = cursor.fetchone()
        conn.close()
        
        return user
    
    def get_all_users(self):
        """
        VULNERABILITY: Exposes all user data including passwords
        """
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users")
        users = cursor.fetchall()
        conn.close()
        
        return users
    
    def create_post(self, title, content, author_id):
        """Create a new blog post"""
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
        """Get all blog posts"""
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM posts")
        posts = cursor.fetchall()
        conn.close()
        
        return posts
    
    def get_post_by_id(self, post_id):
        """Get a specific post by ID"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # VULNERABILITY: SQL Injection possible
        cursor.execute(f"SELECT * FROM posts WHERE id={post_id}")
        post = cursor.fetchone()
        conn.close()
        
        return post


# Global database instance
db = Database()
