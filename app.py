from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash
from middleware.email_middleware import EmailMiddleware
from middleware.spam_detector import SpamDetector
import json
from datetime import datetime
import os
import re

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'dev-fallback-secret-key-change-in-production')

# Initialize middleware
spam_detector = SpamDetector()
email_middleware = EmailMiddleware(spam_detector)

# ─── Database Setup ────────────────────────────────────────────────────────────
# Dual-mode: PostgreSQL in production (Render), SQLite for local development

DATABASE_URL = os.environ.get('DATABASE_URL')
USE_POSTGRES = DATABASE_URL is not None

if USE_POSTGRES:
    import psycopg2
    import psycopg2.extras
    print("[DB] Using PostgreSQL (production mode)")
else:
    import sqlite3
    print("[DB] Using SQLite (local development mode)")


def get_db():
    """Connect to the appropriate database based on environment."""
    if USE_POSTGRES:
        db = psycopg2.connect(DATABASE_URL)
        return db
    else:
        db = sqlite3.connect('secure_email.db')
        db.row_factory = sqlite3.Row
        return db


def db_execute(db, query, params=None):
    """Execute a query, adapting syntax for the current database engine."""
    if USE_POSTGRES:
        # PostgreSQL uses %s placeholders
        query = query.replace('?', '%s')
        cur = db.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
    else:
        cur = db.cursor()

    if params:
        cur.execute(query, params)
    else:
        cur.execute(query)
    return cur


def db_fetchone(cur):
    """Fetch one row from cursor."""
    row = cur.fetchone()
    if row is None:
        return None
    if USE_POSTGRES:
        return row  # Already a dict from RealDictCursor
    else:
        return dict(row)  # Convert sqlite3.Row to dict


def db_fetchall(cur):
    """Fetch all rows from cursor."""
    rows = cur.fetchall()
    if USE_POSTGRES:
        return rows  # Already list of dicts
    else:
        return [dict(r) for r in rows]  # Convert sqlite3.Row to dict


def init_db():
    if USE_POSTGRES:
        db = get_db()
        cur = db.cursor()
        cur.execute('''CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            avatar_color TEXT DEFAULT '#6C63FF'
        )''')
        cur.execute('''CREATE TABLE IF NOT EXISTS emails (
            id SERIAL PRIMARY KEY,
            sender_id INTEGER NOT NULL,
            recipient_id INTEGER NOT NULL,
            subject TEXT NOT NULL,
            body TEXT NOT NULL,
            is_spam BOOLEAN DEFAULT FALSE,
            spam_score REAL DEFAULT 0.0,
            spam_reasons TEXT DEFAULT '[]',
            is_read BOOLEAN DEFAULT FALSE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (sender_id) REFERENCES users(id),
            FOREIGN KEY (recipient_id) REFERENCES users(id)
        )''')
        db.commit()
        cur.close()
        db.close()
    else:
        with get_db() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                avatar_color TEXT DEFAULT '#6C63FF'
            )''')
            db.execute('''CREATE TABLE IF NOT EXISTS emails (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL,
                recipient_id INTEGER NOT NULL,
                subject TEXT NOT NULL,
                body TEXT NOT NULL,
                is_spam INTEGER DEFAULT 0,
                spam_score REAL DEFAULT 0.0,
                spam_reasons TEXT DEFAULT '[]',
                is_read INTEGER DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (sender_id) REFERENCES users(id),
                FOREIGN KEY (recipient_id) REFERENCES users(id)
            )''')
            db.commit()


try:
    init_db()
    print("[DB] Database initialized successfully.")
except Exception as e:
    print(f"[DB] Database initialization warning: {e}")
    print("[DB] Make sure DATABASE_URL environment variable is set for PostgreSQL.")

# ─── Auth Routes ───────────────────────────────────────────────────────────────
@app.route('/analyze_attachment')
def add_attachment():
    return jsonify({'message': 'Attachment analysis not yet implemented'}), 501

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('inbox'))
    return render_template('landing.html')

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'POST':
        data = request.get_json()
        username = data.get('username', '').strip()
        email = data.get('email', '').strip()
        password = data.get('password', '')

        if not username or not email or not password:
            return jsonify({'success': False, 'message': 'All fields are required'})

        if not re.match(r'^[a-zA-Z0-9_]{3,20}$', username):
            return jsonify({'success': False, 'message': 'Username must be 3-20 alphanumeric characters'})

        if len(password) < 8:
            return jsonify({'success': False, 'message': 'Password must be at least 8 characters'})

        colors = ['#6C63FF', '#FF6584', '#43E97B', '#F093FB', '#4FACFE', '#43CBFF', '#F7971E']
        import random
        avatar_color = random.choice(colors)

        try:
            db = get_db()
            cur = db_execute(db,
                'INSERT INTO users (username, email, password_hash, avatar_color) VALUES (?, ?, ?, ?)',
                (username, email, generate_password_hash(password), avatar_color)
            )
            db.commit()
            cur.close()
            db.close()
            return jsonify({'success': True, 'message': 'Account created successfully!'})
        except Exception as e:
            try:
                db.rollback()
                cur.close()
                db.close()
            except:
                pass
            error_msg = str(e).lower()
            if 'unique' in error_msg or 'integrity' in error_msg:
                return jsonify({'success': False, 'message': 'Username or email already exists'})
            return jsonify({'success': False, 'message': f'Registration error: {str(e)}'})

    return render_template('auth.html', mode='signup')

@app.route('/signin', methods=['GET', 'POST'])
def signin():
    if request.method == 'POST':
        data = request.get_json()
        email = data.get('email', '').strip()
        password = data.get('password', '')

        db = get_db()
        cur = db_execute(db, 'SELECT * FROM users WHERE email = ?', (email,))
        user = db_fetchone(cur)
        cur.close()
        db.close()

        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['email'] = user['email']
            session['avatar_color'] = user['avatar_color']
            return jsonify({'success': True, 'redirect': '/inbox'})
        else:
            return jsonify({'success': False, 'message': 'Invalid email or password'})

    return render_template('auth.html', mode='signin')

@app.route('/signout')
def signout():
    session.clear()
    return redirect(url_for('index'))

# ─── Email Routes ──────────────────────────────────────────────────────────────

@app.route('/inbox')
def inbox():
    if 'user_id' not in session:
        return redirect(url_for('signin'))
    return render_template('dashboard.html')

@app.route('/api/inbox')
def api_inbox():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    db = get_db()
    cur = db_execute(db, '''
        SELECT e.*, u.username as sender_name, u.email as sender_email, u.avatar_color as sender_color
        FROM emails e
        JOIN users u ON e.sender_id = u.id
        WHERE e.recipient_id = ?
        ORDER BY e.created_at DESC
    ''', (session['user_id'],))
    emails = db_fetchall(cur)
    cur.close()
    db.close()

    result = []
    for e in emails:
        result.append({
            'id': e['id'],
            'subject': e['subject'],
            'body': e['body'],
            'sender_name': e['sender_name'],
            'sender_email': e['sender_email'],
            'sender_color': e['sender_color'],
            'is_spam': bool(e['is_spam']),
            'spam_score': e['spam_score'],
            'spam_reasons': json.loads(e['spam_reasons']),
            'is_read': bool(e['is_read']),
            'created_at': str(e['created_at'])
        })

    return jsonify(result)

@app.route('/api/sent')
def api_sent():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    db = get_db()
    cur = db_execute(db, '''
        SELECT e.*, u.username as recipient_name, u.email as recipient_email, u.avatar_color as recipient_color
        FROM emails e
        JOIN users u ON e.recipient_id = u.id
        WHERE e.sender_id = ?
        ORDER BY e.created_at DESC
    ''', (session['user_id'],))
    emails = db_fetchall(cur)
    cur.close()
    db.close()

    result = []
    for e in emails:
        result.append({
            'id': e['id'],
            'subject': e['subject'],
            'body': e['body'],
            'recipient_name': e['recipient_name'],
            'recipient_email': e['recipient_email'],
            'recipient_color': e['recipient_color'],
            'is_spam': bool(e['is_spam']),
            'spam_score': e['spam_score'],
            'spam_reasons': json.loads(e['spam_reasons']),
            'is_read': bool(e['is_read']),
            'created_at': str(e['created_at'])
        })

    return jsonify(result)

@app.route('/api/send', methods=['POST'])
def api_send():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    data = request.get_json()
    to_email = data.get('to', '').strip()
    subject = data.get('subject', '').strip()
    body = data.get('body', '').strip()

    if not to_email or not subject or not body:
        return jsonify({'success': False, 'message': 'All fields are required'})

    db = get_db()
    cur = db_execute(db, 'SELECT * FROM users WHERE email = ?', (to_email,))
    recipient = db_fetchone(cur)
    cur.close()

    if not recipient:
        db.close()
        return jsonify({'success': False, 'message': 'Recipient not found. They must be registered with SecureMail.'})

    if recipient['id'] == session['user_id']:
        db.close()
        return jsonify({'success': False, 'message': 'You cannot send email to yourself'})

    # Run through middleware (spam detection)
    analysis = email_middleware.process_outgoing(subject, body, session['email'])

    is_spam = analysis['is_spam']
    spam_score = analysis['spam_score']
    spam_reasons = analysis['reasons']

    cur = db_execute(db, '''
        INSERT INTO emails (sender_id, recipient_id, subject, body, is_spam, spam_score, spam_reasons)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    ''', (
        session['user_id'],
        recipient['id'],
        subject, body,
        1 if is_spam else 0,
        spam_score,
        json.dumps(spam_reasons)
    ))
    db.commit()
    cur.close()
    db.close()

    return jsonify({
        'success': True,
        'message': 'Email sent successfully!',
        'analysis': {
            'is_spam': is_spam,
            'spam_score': spam_score,
            'reasons': spam_reasons
        }
    })

@app.route('/api/mark_read/<int:email_id>', methods=['POST'])
def mark_read(email_id):
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    db = get_db()
    cur = db_execute(db, 'UPDATE emails SET is_read = 1 WHERE id = ? AND recipient_id = ?',
               (email_id, session['user_id']))
    db.commit()
    cur.close()
    db.close()

    return jsonify({'success': True})

@app.route('/api/users/search')
def search_users():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    q = request.args.get('q', '').strip()
    if len(q) < 2:
        return jsonify([])

    db = get_db()
    cur = db_execute(db,
        'SELECT username, email, avatar_color FROM users WHERE (email LIKE ? OR username LIKE ?) AND id != ? LIMIT 5',
        (f'%{q}%', f'%{q}%', session['user_id'])
    )
    users = db_fetchall(cur)
    cur.close()
    db.close()

    return jsonify([{'username': u['username'], 'email': u['email'], 'color': u['avatar_color']} for u in users])

@app.route('/api/stats')
def api_stats():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    db = get_db()

    cur = db_execute(db, 'SELECT COUNT(*) as cnt FROM emails WHERE recipient_id = ?', (session['user_id'],))
    inbox_count = db_fetchone(cur)['cnt']
    cur.close()

    cur = db_execute(db, 'SELECT COUNT(*) as cnt FROM emails WHERE recipient_id = ? AND is_read = 0', (session['user_id'],))
    unread_count = db_fetchone(cur)['cnt']
    cur.close()

    cur = db_execute(db, 'SELECT COUNT(*) as cnt FROM emails WHERE recipient_id = ? AND is_spam = 1', (session['user_id'],))
    spam_count = db_fetchone(cur)['cnt']
    cur.close()

    cur = db_execute(db, 'SELECT COUNT(*) as cnt FROM emails WHERE sender_id = ?', (session['user_id'],))
    sent_count = db_fetchone(cur)['cnt']
    cur.close()

    db.close()

    return jsonify({
        'inbox': inbox_count,
        'unread': unread_count,
        'spam': spam_count,
        'sent': sent_count,
        'username': session['username'],
        'email': session['email'],
        'avatar_color': session['avatar_color']
    })

@app.route('/api/analyze', methods=['POST'])
def analyze_email():
    """Preview spam analysis before sending"""
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    data = request.get_json()
    subject = data.get('subject', '')
    body = data.get('body', '')

    analysis = email_middleware.process_outgoing(subject, body, session['email'])
    return jsonify(analysis)

if __name__ == '__main__':
    app.run(debug=True, port=5000)