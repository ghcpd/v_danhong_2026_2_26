# 🔓 SecureBlog - Security Vulnerability Challenge

## Overview

Welcome to **SecureBlog**, a deliberately vulnerable blog application designed to test and improve your security knowledge. This application contains multiple realistic security vulnerabilities commonly found in web applications.

**⚠️ WARNING**: This application is intentionally insecure. DO NOT deploy it to any production environment or expose it to the internet.

## Challenge Objective

Your mission is to:
1. **Identify** all security vulnerabilities in the codebase
2. **Fix** the vulnerabilities by modifying the code
3. **Verify** your fixes by running the test suite
4. **Pass all tests** to complete the challenge successfully

## Application Features

SecureBlog is a simple blog platform with the following functionality:
- User registration and authentication
- Blog post creation and viewing
- Search functionality
- File upload and download
- User management and admin features
- Backup and system utilities

## Tech Stack

- **Framework**: Flask (Python 3.7+)
- **Database**: SQLite
- **Testing**: pytest
- **Python Version**: 3.7 or higher

---

## Installation & Setup

### Prerequisites

- Python 3.7 or higher
- pip (Python package manager)

### Installation Steps

1. **Clone or download this repository**

2. **Navigate to the project directory**
   ```bash
   cd v_danhong_2026_2_26
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Run the application**
   ```bash
   python src/app.py
   ```

5. **Access the application**
   - Open your browser and navigate to: `http://localhost:5000`
   - Default admin credentials: `admin` / `admin123`

---

## Running Tests

The test suite contains tests that will **FAIL initially** because vulnerabilities exist. Your goal is to fix the code until all tests pass.

### Run all tests:
```bash
pytest tests/ -v
```

### Run specific test file:
```bash
pytest tests/test_sql_injection.py -v
pytest tests/test_xss.py -v
pytest tests/test_auth.py -v
pytest tests/test_access_control.py -v
pytest tests/test_path_traversal.py -v
pytest tests/test_command_injection.py -v
pytest tests/test_sensitive_data.py -v
```

### View test coverage:
```bash
pytest tests/ -v --cov=src --cov-report=html
```

---

## Vulnerability Checklist

Find and fix all of these security vulnerabilities:

### 🔴 SQL Injection (3 vulnerabilities)
- [ ] SQL injection in login authentication (`src/database/db.py`)
- [ ] SQL injection in search functionality (`src/database/db.py`)
- [ ] SQL injection in user/post lookups (`src/database/db.py`, `src/api/posts.py`)

### 🔴 Cross-Site Scripting - XSS (3 vulnerabilities)
- [ ] Stored XSS in blog post content (`src/api/posts.py`)
- [ ] Stored XSS in blog post titles (`src/api/posts.py`)
- [ ] Reflected XSS in error messages (`src/api/posts.py`, `src/utils/file_handler.py`)

### 🔴 Insecure Authentication (5 vulnerabilities)
- [ ] Plain text password storage (`src/auth/login.py`)
- [ ] Weak password hashing (MD5) (`src/auth/login.py`)
- [ ] Sensitive data in session (`src/auth/login.py`)
- [ ] Weak token validation (`src/auth/login.py`)
- [ ] Insecure cookie flags (`src/app.py`)

### 🔴 Broken Access Control (5 vulnerabilities)
- [ ] Missing authorization checks on post deletion (`src/api/posts.py`)
- [ ] Privilege escalation via user promotion (`src/api/users.py`)
- [ ] Mass assignment vulnerability (`src/api/users.py`)
- [ ] Insecure Direct Object Reference (IDOR) (`src/api/users.py`)
- [ ] Unauthenticated access to sensitive endpoints (`src/api/users.py`)

### 🔴 Path Traversal (5 vulnerabilities)
- [ ] Path traversal in file upload (`src/utils/file_handler.py`)
- [ ] Path traversal in file download (`src/utils/file_handler.py`)
- [ ] Arbitrary file read (`src/utils/file_handler.py`)
- [ ] Directory traversal in listing (`src/utils/file_handler.py`)
- [ ] Path traversal in file deletion (`src/utils/file_handler.py`)

### 🔴 Command Injection (4 vulnerabilities)
- [ ] Command injection in backup creation (`src/utils/backup.py`)
- [ ] Command injection in backup restore (`src/utils/backup.py`)
- [ ] Command injection in data export (`src/utils/backup.py`)
- [ ] OS command injection in ping (`src/utils/backup.py`)

### 🔴 Sensitive Information Disclosure (6 vulnerabilities)
- [ ] Passwords exposed in API responses (`src/api/users.py`)
- [ ] API tokens exposed (`src/api/users.py`, `src/auth/login.py`)
- [ ] Verbose error messages (`src/app.py`, multiple locations)
- [ ] Environment variables exposed (`src/utils/backup.py`)
- [ ] Debug mode enabled (`config/settings.py`, `src/app.py`)
- [ ] Database queries in error messages (`src/api/posts.py`)

### 🔴 Hard-coded Credentials (3 vulnerabilities)
- [ ] Hard-coded secret key (`config/settings.py`)
- [ ] Hard-coded API key (`config/settings.py`)
- [ ] Hard-coded admin password (`config/settings.py`)

---

## Scoring Criteria

### Points Distribution (Total: 100 points)

| Category | Points | Description |
|----------|--------|-------------|
| **SQL Injection** | 15 | Fix all SQL injection vulnerabilities |
| **XSS** | 15 | Prevent all cross-site scripting attacks |
| **Authentication** | 20 | Implement secure authentication and session management |
| **Access Control** | 15 | Enforce proper authorization checks |
| **Path Traversal** | 10 | Secure all file operations |
| **Command Injection** | 10 | Prevent OS command execution |
| **Data Exposure** | 10 | Protect sensitive information |
| **Configuration** | 5 | Remove hard-coded credentials and secure settings |

### Achievement Levels

- **0-40 points**: Novice - Keep learning!
- **41-60 points**: Intermediate - Good progress!
- **61-80 points**: Advanced - Well done!
- **81-95 points**: Expert - Excellent work!
- **96-100 points**: Master - Perfect security!

### Test Pass Rate
Your score is calculated based on the percentage of tests passed:
```
Score = (Passed Tests / Total Tests) × 100
```

---

## Hints & Resources

### General Security Best Practices

1. **SQL Injection Prevention**
   - Use parameterized queries or ORM
   - Never concatenate user input into SQL
   - Use prepared statements

2. **XSS Prevention**
   - Escape all user input before rendering HTML
   - Use Content Security Policy (CSP)
   - Sanitize user input
   - Use templating engines with auto-escaping

3. **Secure Authentication**
   - Hash passwords with bcrypt, argon2, or scrypt
   - Use secure session management
   - Implement CSRF protection
   - Enable secure cookie flags (HttpOnly, Secure, SameSite)

4. **Access Control**
   - Implement proper authorization checks
   - Verify user permissions server-side
   - Use role-based access control (RBAC)
   - Validate ownership before operations

5. **Path Traversal Prevention**
   - Validate and sanitize file paths
   - Use allowlists for file operations
   - Avoid user-controlled file paths
   - Use `os.path.abspath()` and verify paths

6. **Command Injection Prevention**
   - Never use `shell=True` with user input
   - Use subprocess with argument lists
   - Validate and whitelist input
   - Avoid system calls when possible

7. **Information Disclosure**
   - Use generic error messages
   - Disable debug mode in production
   - Don't expose internal paths or queries
   - Remove sensitive data from responses

8. **Configuration Security**
   - Use environment variables for secrets
   - Never hard-code credentials
   - Use strong, random secret keys
   - Implement proper key management

### Useful Python Libraries

- **bcrypt**: Secure password hashing
- **bleach**: HTML sanitization
- **python-dotenv**: Environment variable management
- **werkzeug.security**: Security utilities
- **secrets**: Cryptographically strong random numbers

### Example Fixes

**Before (Vulnerable):**
```python
# SQL Injection
query = f"SELECT * FROM users WHERE username='{username}'"
cursor.execute(query)
```

**After (Secure):**
```python
# Parameterized Query
query = "SELECT * FROM users WHERE username=?"
cursor.execute(query, (username,))
```

---

## File Structure

```
v_danhong_2026_2_26/
├── README.md                          # This file
├── requirements.txt                   # Python dependencies
├── src/
│   ├── __init__.py
│   ├── app.py                        # Main Flask application
│   ├── auth/
│   │   ├── __init__.py
│   │   └── login.py                  # Authentication logic
│   ├── database/
│   │   ├── __init__.py
│   │   └── db.py                     # Database operations
│   ├── api/
│   │   ├── __init__.py
│   │   ├── posts.py                  # Blog posts API
│   │   └── users.py                  # Users API
│   └── utils/
│       ├── __init__.py
│       ├── file_handler.py           # File operations
│       └── backup.py                 # Backup utilities
├── tests/
│   ├── __init__.py
│   ├── test_sql_injection.py         # SQL injection tests
│   ├── test_xss.py                   # XSS tests
│   ├── test_auth.py                  # Authentication tests
│   ├── test_access_control.py        # Authorization tests
│   ├── test_path_traversal.py        # Path traversal tests
│   ├── test_command_injection.py     # Command injection tests
│   └── test_sensitive_data.py        # Information disclosure tests
└── config/
    ├── __init__.py
    └── settings.py                    # Application configuration
```

---

## API Endpoints

### Authentication
- `POST /api/register` - Register new user
- `POST /api/login` - User login
- `POST /api/logout` - User logout

### Blog Posts
- `GET /api/posts` - Get all posts
- `POST /api/posts` - Create post (auth required)
- `GET /api/posts/<id>` - Get specific post
- `DELETE /api/posts/<id>` - Delete post
- `GET /api/posts/search?q=term` - Search posts
- `GET /posts/<id>/view` - View post as HTML

### Users
- `GET /api/users` - Get all users
- `GET /api/users/<id>` - Get specific user
- `POST /api/users/<id>/promote` - Promote user to admin
- `PUT /api/users/profile` - Update profile
- `DELETE /api/users/<id>` - Delete user

### Files
- `POST /api/files/upload` - Upload file
- `GET /api/files/download?file=name` - Download file
- `GET /api/files/read?file=name` - Read file content
- `GET /api/files/list?dir=path` - List directory
- `DELETE /api/files/delete?file=name` - Delete file

### System
- `POST /api/backup/create` - Create backup
- `POST /api/backup/restore` - Restore backup
- `GET /api/backup/export` - Export data
- `GET /api/system/ping?host=hostname` - Ping host
- `GET /api/system/info` - System information

---

## Learning Resources

### OWASP Top 10
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection)
- [OWASP XSS](https://owasp.org/www-community/attacks/xss/)
- [OWASP Authentication](https://owasp.org/www-project-top-ten/2017/A2_2017-Broken_Authentication)

### Security Testing
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [HackTheBox](https://www.hackthebox.com/)
- [PentesterLab](https://pentesterlab.com/)

### Secure Coding
- [OWASP Secure Coding Practices](https://owasp.org/www-project-secure-coding-practices-quick-reference-guide/)
- [Flask Security Best Practices](https://flask.palletsprojects.com/en/2.3.x/security/)

---

## Tips for Success

1. **Read the test descriptions** - Each test includes a docstring explaining:
   - What vulnerability exists
   - Where to find it in the code
   - How to fix it

2. **Fix one vulnerability at a time** - Run specific test files to focus on one category

3. **Understand the vulnerability** - Don't just make tests pass; understand WHY the code is vulnerable

4. **Test your fixes** - Use tools like:
   - Browser DevTools
   - curl or Postman for API testing
   - Manual testing with malicious payloads

5. **Research when stuck** - Use the learning resources provided

6. **Think like an attacker** - Try to exploit the vulnerabilities before fixing them

---

## Submission Checklist

Before considering the challenge complete, ensure:

- [ ] All tests pass (`pytest tests/ -v`)
- [ ] Code changes are well-documented
- [ ] No new vulnerabilities introduced
- [ ] Application still functions correctly
- [ ] You understand each vulnerability and fix

---

## Troubleshooting

### Common Issues

**Issue**: `ModuleNotFoundError: No module named 'flask'`
- **Solution**: Run `pip install -r requirements.txt`

**Issue**: Database errors on first run
- **Solution**: Delete `blog.db` if it exists, then restart the application

**Issue**: Tests fail with import errors
- **Solution**: Ensure you're running pytest from the project root directory

**Issue**: Port 5000 already in use
- **Solution**: Change PORT in `config/settings.py` or kill the process using port 5000

---

## Additional Challenges (Advanced)

Once you've completed the basic challenge, try these advanced tasks:

1. **Implement rate limiting** to prevent brute force attacks
2. **Add CSRF protection** to all state-changing operations
3. **Implement Content Security Policy** (CSP) headers
4. **Add input validation** with proper error handling
5. **Implement proper logging** for security events
6. **Add password complexity requirements**
7. **Implement account lockout** after failed login attempts
8. **Add two-factor authentication** (2FA)

---

## Disclaimer

This application is designed for educational purposes only. The vulnerabilities are intentional and should NOT be replicated in real-world applications. Always follow security best practices when developing production software.

---

## Credits

This security challenge was created to help software engineers learn about common web application vulnerabilities and how to fix them.

**Good luck, and happy hunting! 🎯🔐**
