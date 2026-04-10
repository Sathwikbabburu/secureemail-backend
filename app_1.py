from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash
from middleware.email_middleware import EmailMiddleware
from middleware.spam_detector import SpamDetector
import psycopg2
import psycopg2.extras
import json
from datetime import datetime
import os
import re
import base64

app = Flask(__name__)
app.secret_key = os.urandom(24)

# Initialize middleware
spam_detector = SpamDetector()
email_middleware = EmailMiddleware(spam_detector)

# ─── Database Setup ────────────────────────────────────────────────────────────

DB_URI = os.environ.get("DATABASE_URL", "postgres://avnadmin:<redacted>@pg-2629b43d-babburusunny-2ca5.d.aivencloud.com:13056/defaultdb?sslmode=require")

class DBWrapper:
    def __init__(self):
        self.conn = psycopg2.connect(DB_URI)
        
    def execute(self, query, params=None):
        cur = self.conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        query = query.replace('?', '%s')
        if params is None:
            cur.execute(query)
        else:
            cur.execute(query, params)
        return cur
        
    def commit(self):
        self.conn.commit()
        
    def close(self):
        self.conn.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is None:
            self.commit()
        else:
            self.conn.rollback()
        self.close()

def get_db():
    return DBWrapper()

def init_db():
    with get_db() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            avatar_color TEXT DEFAULT '#6C63FF'
        )''')
        db.execute('''CREATE TABLE IF NOT EXISTS emails (
            id SERIAL PRIMARY KEY,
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
        # Attachments table — stores files linked to an email
        db.execute('''CREATE TABLE IF NOT EXISTS attachments (
            id SERIAL PRIMARY KEY,
            email_id INTEGER NOT NULL,
            filename TEXT NOT NULL,
            mime_type TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            data TEXT NOT NULL,          -- base64-encoded file content
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (email_id) REFERENCES emails(id) ON DELETE CASCADE
        )''')
        db.commit()

init_db()

# ─── Auth Routes ───────────────────────────────────────────────────────────────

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
            with get_db() as db:
                db.execute(
                    'INSERT INTO users (username, email, password_hash, avatar_color) VALUES (?, ?, ?, ?)',
                    (username, email, generate_password_hash(password), avatar_color)
                )
                db.commit()
            return jsonify({'success': True, 'message': 'Account created successfully!'})
        except psycopg2.IntegrityError:
            return jsonify({'success': False, 'message': 'Username or email already exists'})

    return render_template('auth.html', mode='signup')

@app.route('/signin', methods=['GET', 'POST'])
def signin():
    if request.method == 'POST':
        data = request.get_json()
        email = data.get('email', '').strip()
        password = data.get('password', '')

        with get_db() as db:
            user = db.execute('SELECT * FROM users WHERE email = ?', (email,)).fetchone()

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

def _attach_attachments(db, email_rows):
    """Attach attachment metadata (no data blob) to email dicts."""
    result = []
    for e in email_rows:
        row = dict(e)
        atts = db.execute(
            'SELECT id, filename, mime_type, size_bytes FROM attachments WHERE email_id = ?',
            (row['id'],)
        ).fetchall()
        row['attachments'] = [
            {'id': a['id'], 'filename': a['filename'],
             'mime_type': a['mime_type'], 'size_bytes': a['size_bytes']}
            for a in atts
        ]
        result.append(row)
    return result

@app.route('/api/inbox')
def api_inbox():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    with get_db() as db:
        emails = db.execute('''
            SELECT e.*, u.username as sender_name, u.email as sender_email, u.avatar_color as sender_color
            FROM emails e
            JOIN users u ON e.sender_id = u.id
            WHERE e.recipient_id = ?
            ORDER BY e.created_at DESC
        ''', (session['user_id'],)).fetchall()
        rows = _attach_attachments(db, emails)

    result = []
    for e in rows:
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
            'created_at': e['created_at'],
            'attachments': e['attachments'],
        })

    return jsonify(result)

@app.route('/api/sent')
def api_sent():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    with get_db() as db:
        emails = db.execute('''
            SELECT e.*, u.username as recipient_name, u.email as recipient_email, u.avatar_color as recipient_color
            FROM emails e
            JOIN users u ON e.recipient_id = u.id
            WHERE e.sender_id = ?
            ORDER BY e.created_at DESC
        ''', (session['user_id'],)).fetchall()
        rows = _attach_attachments(db, emails)

    result = []
    for e in rows:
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
            'created_at': e['created_at'],
            'attachments': e['attachments'],
        })

    return jsonify(result)

# Max attachment size: 10 MB per file, 5 files per email
MAX_ATTACHMENT_SIZE = 10 * 1024 * 1024
MAX_ATTACHMENTS = 5

@app.route('/api/send', methods=['POST'])
def api_send():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    data = request.get_json()
    to_email = data.get('to', '').strip()
    subject = data.get('subject', '').strip()
    body = data.get('body', '').strip()
    # attachments: list of {filename, mime_type, data (base64)}
    attachments = data.get('attachments', [])

    if not to_email or not subject or not body:
        return jsonify({'success': False, 'message': 'All fields are required'})

    if len(attachments) > MAX_ATTACHMENTS:
        return jsonify({'success': False, 'message': f'Maximum {MAX_ATTACHMENTS} attachments allowed'})

    # Validate attachments
    for att in attachments:
        try:
            raw = base64.b64decode(att['data'])
            if len(raw) > MAX_ATTACHMENT_SIZE:
                return jsonify({'success': False,
                                'message': f'Attachment "{att["filename"]}" exceeds 10 MB limit'})
            att['_raw_size'] = len(raw)
        except Exception:
            return jsonify({'success': False, 'message': f'Invalid attachment data for "{att.get("filename","?")}"'})

    with get_db() as db:
        recipient = db.execute('SELECT * FROM users WHERE email = ?', (to_email,)).fetchone()

    if not recipient:
        return jsonify({'success': False, 'message': 'Recipient not found. They must be registered with SecureMail.'})

    if recipient['id'] == session['user_id']:
        return jsonify({'success': False, 'message': 'You cannot send email to yourself'})

    # Run through middleware (spam detection)
    analysis = email_middleware.process_outgoing(subject, body, session['email'])

    is_spam = analysis['is_spam']
    spam_score = analysis['spam_score']
    spam_reasons = analysis['reasons']

    with get_db() as db:
        cursor = db.execute('''
            INSERT INTO emails (sender_id, recipient_id, subject, body, is_spam, spam_score, spam_reasons)
            VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id
        ''', (
            session['user_id'],
            recipient['id'],
            subject, body,
            1 if is_spam else 0,
            spam_score,
            json.dumps(spam_reasons)
        ))
        email_id = cursor.fetchone()['id']

        for att in attachments:
            db.execute('''
                INSERT INTO attachments (email_id, filename, mime_type, size_bytes, data)
                VALUES (?, ?, ?, ?, ?)
            ''', (email_id, att['filename'], att.get('mime_type', 'application/octet-stream'),
                  att['_raw_size'], att['data']))

        db.commit()

    return jsonify({
        'success': True,
        'message': 'Email sent successfully!',
        'analysis': {
            'is_spam': is_spam,
            'spam_score': spam_score,
            'reasons': spam_reasons
        }
    })

@app.route('/api/attachment/<int:att_id>')
def download_attachment(att_id):
    """Stream attachment data to the client."""
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    with get_db() as db:
        # Only allow access if user is sender or recipient of the email
        att = db.execute('''
            SELECT a.*, e.sender_id, e.recipient_id
            FROM attachments a
            JOIN emails e ON a.email_id = e.id
            WHERE a.id = ?
        ''', (att_id,)).fetchone()

    if not att:
        return jsonify({'error': 'Not found'}), 404

    uid = session['user_id']
    if att['sender_id'] != uid and att['recipient_id'] != uid:
        return jsonify({'error': 'Forbidden'}), 403

    from flask import Response
    raw = base64.b64decode(att['data'])
    return Response(
        raw,
        mimetype=att['mime_type'],
        headers={
            'Content-Disposition': f'attachment; filename="{att["filename"]}"',
            'Content-Length': str(att['size_bytes'])
        }
    )

@app.route('/api/mark_read/<int:email_id>', methods=['POST'])
def mark_read(email_id):
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    with get_db() as db:
        db.execute('UPDATE emails SET is_read = 1 WHERE id = ? AND recipient_id = ?',
                   (email_id, session['user_id']))
        db.commit()

    return jsonify({'success': True})

@app.route('/api/users/search')
def search_users():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    q = request.args.get('q', '').strip()
    if len(q) < 2:
        return jsonify([])

    with get_db() as db:
        users = db.execute(
            'SELECT username, email, avatar_color FROM users WHERE (email LIKE ? OR username LIKE ?) AND id != ? LIMIT 5',
            (f'%{q}%', f'%{q}%', session['user_id'])
        ).fetchall()

    return jsonify([{'username': u['username'], 'email': u['email'], 'color': u['avatar_color']} for u in users])

@app.route('/api/stats')
def api_stats():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    with get_db() as db:
        inbox_count = db.execute('SELECT COUNT(*) as count FROM emails WHERE recipient_id = ?', (session['user_id'],)).fetchone()['count']
        unread_count = db.execute('SELECT COUNT(*) as count FROM emails WHERE recipient_id = ? AND is_read = 0', (session['user_id'],)).fetchone()['count']
        spam_count = db.execute('SELECT COUNT(*) as count FROM emails WHERE recipient_id = ? AND is_spam = 1', (session['user_id'],)).fetchone()['count']
        sent_count = db.execute('SELECT COUNT(*) as count FROM emails WHERE sender_id = ?', (session['user_id'],)).fetchone()['count']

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