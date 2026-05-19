from flask import Flask, request, jsonify, Response, session
from functools import wraps
import sqlite3
import json
import time
import os
import hashlib
import secrets
from datetime import datetime

app = Flask(__name__)
app.secret_key = os.environ.get('FLASK_SECRET_KEY', 'taskflow-dev-key-change-in-production')

# ============================================================
# DATABASE SETUP
# ============================================================
DB_NAME = 'taskflow.db'


def hash_password(raw_password):
  return hashlib.sha256(raw_password.encode('utf-8')).hexdigest()

def get_db():
    db = sqlite3.connect(DB_NAME)
    db.row_factory = sqlite3.Row # Return dictionaries instead of tuples
    db.execute('PRAGMA journal_mode=WAL')  # Enable WAL mode for better concurrency
    db.execute('PRAGMA timeout=10000')  # 10 second timeout for locked database
    return db

def init_db():
  if not os.path.exists(DB_NAME):
    db = get_db()
    cursor = db.cursor()

    # Create Tickets table
    cursor.execute('''
      CREATE TABLE tickets (
        id TEXT PRIMARY KEY,
        type TEXT,
        requester TEXT,
        requesterDept TEXT,
        facility TEXT,
        priority TEXT,
        filePath TEXT,
        mailingType TEXT,
        dateOfService TEXT,
        mrnOrPatientId TEXT,
        specialInstructions TEXT,
        status TEXT,
        assignedTo TEXT,
        endorsedBy TEXT,
        endorsedAt REAL,
        trackingNumber TEXT,
        createdAt REAL,
        updatedAt REAL,
        completedAt REAL,
        description TEXT,
        category TEXT,
        activityLog TEXT
      )
    ''')

    # Create Notifications table
    cursor.execute('''
      CREATE TABLE notifications (
        id TEXT PRIMARY KEY,
        type TEXT,
        ticketId TEXT,
        message TEXT,
        priority TEXT,
        read INTEGER,
        createdAt REAL
      )
    ''')

    db.commit()
    db.close()
    seed_data()

  ensure_db_schema()

def ensure_db_schema():
    """Apply lightweight schema migrations for existing databases."""
    db = get_db()
    cursor = db.cursor()
    cols = cursor.execute("PRAGMA table_info(tickets)").fetchall()
    col_names = {c['name'] for c in cols}

    if 'completedAt' not in col_names:
        cursor.execute("ALTER TABLE tickets ADD COLUMN completedAt REAL")

    cursor.execute('''
      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        fullName TEXT NOT NULL UNIQUE,
        email TEXT NOT NULL UNIQUE,
        role TEXT NOT NULL,
        department TEXT,
        status TEXT NOT NULL,
        passwordHash TEXT NOT NULL,
        mustChangePassword INTEGER NOT NULL,
        createdAt REAL NOT NULL,
        updatedAt REAL NOT NULL,
        lastLoginAt REAL
      )
    ''')

    user_cols = cursor.execute("PRAGMA table_info(users)").fetchall()
    user_col_names = {c['name'] for c in user_cols}
    if 'lastLoginAt' not in user_col_names:
      cursor.execute("ALTER TABLE users ADD COLUMN lastLoginAt REAL")

    cursor.execute('''
      CREATE TABLE IF NOT EXISTS account_audit_log (
        id TEXT PRIMARY KEY,
        action TEXT NOT NULL,
        targetUserId TEXT,
        targetUserName TEXT,
        performedById TEXT,
        performedByName TEXT,
        timestamp REAL NOT NULL,
        detail TEXT
      )
    ''')

    db.commit()
    db.close()
    seed_users_if_empty()

def seed_users_if_empty():
    db = get_db()
    cursor = db.cursor()
    existing = cursor.execute("SELECT COUNT(*) AS count FROM users").fetchone()['count']
    if existing:
        db.close()
        return

    now = time.time() * 1000
    default_password_hash = hash_password('welcome123')
    users = [
      ('usr-0001', 'Sarah Chen', 'sarah.chen@taskflow.local', 'manager', 'Back Office', 'active', default_password_hash, 0, now, now, None),
      ('usr-0002', 'Mike Rodriguez', 'mike.rodriguez@taskflow.local', 'operator', 'Back Office', 'active', default_password_hash, 0, now, now, None),
      ('usr-0003', 'Anna Kowalski', 'anna.kowalski@taskflow.local', 'operator', 'Back Office', 'active', default_password_hash, 0, now, now, None),
      ('usr-0004', 'David Park', 'david.park@taskflow.local', 'operator', 'Back Office', 'active', default_password_hash, 0, now, now, None),
      ('usr-guest', 'Guest User', 'guest@taskflow.local', 'requester', '', 'active', hash_password('guest'), 0, now, now, None),
    ]
    cursor.executemany('''
      INSERT INTO users (id, fullName, email, role, department, status, passwordHash, mustChangePassword, createdAt, updatedAt, lastLoginAt)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', users)
    db.commit()
    db.close()

# ============================================================
# AUDIT & AUTH HELPERS
# ============================================================

def log_account_action(db, action, target_user_id, target_user_name, performed_by_id, performed_by_name, detail=''):
    """Insert a record into account_audit_log."""
    now = time.time() * 1000
    log_id = f"aal-{int(now)}-{os.urandom(2).hex()}"
    db.execute('''
        INSERT INTO account_audit_log (id, action, targetUserId, targetUserName, performedById, performedByName, timestamp, detail)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', (log_id, action, target_user_id, target_user_name, performed_by_id, performed_by_name, now, detail))

def get_current_user_info():
    """Return (id, fullName) of the authenticated session user, or ('system', 'System') if none."""
    user_id = session.get('user_id')
    if not user_id:
        return ('system', 'System')
    db = get_db()
    row = db.execute('SELECT id, fullName FROM users WHERE id=?', (user_id,)).fetchone()
    db.close()
    if row:
        return (row['id'], row['fullName'])
    return ('system', 'System')

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('user_id'):
            return jsonify({"error": "Authentication required"}), 401
        return f(*args, **kwargs)
    return decorated

def seed_data():
    db = get_db()
    cursor = db.cursor()
    now = time.time() * 1000
    h = 3600000

    seeds = [
        ('TKT-2025-0001', 'printing', 'Jennifer Liu', 'Compliance', 'Main Office', 'high', '//server/docs/compliance/q4_report.pdf', 'tracking-number', '2025-01-15', 'MRN-4820173', 'Needs certified mail with return receipt', 'in-progress', 'Mike Rodriguez', 'Sarah Chen', now - 5.5*h, None, now - 6*h, now - 6*h, None, None),
        ('TKT-2025-0002', 'printing', 'Tom Walsh', 'HR', 'Branch North', 'normal', '//server/hr/onboarding/new_hire_packet.docx', 'regular', '', '', 'New hire starting Monday', 'endorsed', 'Anna Kowalski', 'Anna Kowalski', now - 3*h, None, now - 4*h, now - 4*h, None, None),
        ('TKT-2025-0003', 'printing', 'Rachel Kim', 'Legal', 'Main Office', 'urgent', '//server/legal/contracts/vendor_agreement_v3.pdf', 'mailing-book', '', '', 'Must go out today — client deadline', 'pending', None, None, None, None, now - 0.5*h, now - 0.5*h, None, None),
        ('TKT-2025-0004', 'other', 'Marcus Brown', 'Finance', 'Branch South', 'normal', '', '', '', '', 'Enter Q4 expense receipts into the tracking spreadsheet.', 'completed', 'David Park', 'Sarah Chen', now - 7*h, 'TRK-9482736102', now - 8*h, now - 2*h, 'Enter Q4 expense receipts into the tracking spreadsheet. Approximately 45 receipts, sorted by department.', 'data-entry'),
        ('TKT-2025-0005', 'printing', 'Lisa Chen', 'Marketing', 'Main Office', 'low', '//server/mkt/flyers/holiday_sale.pdf', 'regular', '', '', 'Fold in half before mailing', 'pending', None, None, None, None, now - 24*h, now - 24*h, None, None),
        ('TKT-2025-0006', 'other', 'James Park', 'Operations', 'Warehouse', 'high', '', '', '', '', 'Archive all 2024 purchase orders to off-site storage.', 'endorsed', 'Sarah Chen', 'Sarah Chen', now - 1.5*h, None, now - 2*h, now - 2*h, 'Archive all 2024 purchase orders to off-site storage. Need labels and boxes prepared.', 'filing'),
        ('TKT-2025-0007', 'printing', 'Amy Torres', 'Client Services', 'Branch North', 'normal', '//server/clients/welcome_kit.pdf', 'tracking-number', '2025-01-20', 'PID-0092384', 'Client requested delivery confirmation', 'pending', None, None, None, None, now - 1*h, now - 1*h, None, None),
    ]

    for s in seeds:
        activity_log = json.dumps([
            {"timestamp": s[14] or s[15], "action": "created", "by": s[2], "detail": "Ticket created"}
        ])
        cursor.execute('''
            INSERT INTO tickets (id, type, requester, requesterDept, facility, priority, filePath, mailingType, 
            dateOfService, mrnOrPatientId, specialInstructions, status, assignedTo, endorsedBy, endorsedAt, 
            trackingNumber, createdAt, updatedAt, description, category, activityLog)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (*s, activity_log))

    # Seed Notifications
    notifs = [
        ('n-10001', 'new_ticket', 'TKT-2025-0003', 'Urgent printing request from Rachel Kim — client deadline today', 'urgent', 0, now - 0.5*h),
        ('n-10002', 'new_ticket', 'TKT-2025-0007', 'New printing request from Amy Torres', 'normal', 0, now - 1*h),
        ('n-10003', 'status_change', 'TKT-2025-0001', 'TKT-2025-0001 is now in progress', 'high', 0, now - 5*h),
        ('n-10004', 'assigned', 'TKT-2025-0006', 'You were assigned TKT-2025-0006', 'high', 0, now - 1.5*h),
    ]
    
    for n in notifs:
        cursor.execute('INSERT INTO notifications (id, type, ticketId, message, priority, read, createdAt) VALUES (?, ?, ?, ?, ?, ?, ?)', n)

    db.commit()
    db.close()


# ============================================================
# API ENDPOINTS
# ============================================================

def get_next_num():
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT id FROM tickets ORDER BY id DESC LIMIT 1")
    row = cursor.fetchone()
    if row:
        return int(row['id'].split('-')[2]) + 1
    return 1

@app.route('/api/tickets', methods=['GET'])
def api_get_tickets():
    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT * FROM tickets ORDER BY createdAt DESC")
    rows = cursor.fetchall()
    tickets = []
    for row in rows:
        t = dict(row)
        t['activityLog'] = json.loads(t['activityLog']) if t['activityLog'] else []
        tickets.append(t)
    return jsonify(tickets)

@app.route('/api/tickets', methods=['POST'])
def api_create_ticket():
    data = request.json
    user = request.headers.get('X-User', 'Unknown')
    db = get_db()
    cursor = db.cursor()
    
    num = get_next_num()
    now = time.time() * 1000
    ticket_id = f"TKT-{datetime.now().year}-{str(num).zfill(4)}"
    
    activity_log = json.dumps([{"timestamp": now, "action": "created", "by": data.get('requester', user), "detail": "Ticket created"}])
    
    cursor.execute('''
        INSERT INTO tickets (id, type, requester, requesterDept, facility, priority, filePath, mailingType, 
        dateOfService, mrnOrPatientId, specialInstructions, status, assignedTo, endorsedBy, endorsedAt, 
        trackingNumber, createdAt, updatedAt, description, category, activityLog)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, NULL, NULL, NULL, ?, ?, ?, ?, ?)
    ''', (
        ticket_id, data.get('type'), data.get('requester'), data.get('requesterDept'), 
        data.get('facility'), data.get('priority'), data.get('filePath'), data.get('mailingType'),
        data.get('dateOfService', ''), data.get('mrnOrPatientId', ''), data.get('specialInstructions', ''),
        now, now, data.get('description', ''), data.get('category', ''), activity_log
    ))
    
    # Create notification
    notif_id = f"n-{int(now)}-{os.urandom(4).hex()}"
    cursor.execute('INSERT INTO notifications (id, type, ticketId, message, priority, read, createdAt) VALUES (?, ?, ?, ?, ?, 0, ?)',
        (notif_id, 'new_ticket', ticket_id, f"New {data.get('type')} request from {data.get('requester')}", data.get('priority'), now))
    
    db.commit()
    
    t = dict(db.execute("SELECT * FROM tickets WHERE id=?", (ticket_id,)).fetchone())
    t['activityLog'] = json.loads(t['activityLog'])
    return jsonify(t), 201

@app.route('/api/tickets/<id>', methods=['GET'])
def api_get_ticket(id):
    db = get_db()
    row = db.execute("SELECT * FROM tickets WHERE id=?", (id,)).fetchone()
    if not row:
        return jsonify({"error": "Ticket not found"}), 404
    t = dict(row)
    t['activityLog'] = json.loads(t['activityLog']) if t['activityLog'] else []
    return jsonify(t)

@app.route('/api/tickets/<id>/endorse', methods=['PUT'])
def api_endorse_ticket(id):
    user = request.headers.get('X-User', 'Unknown')
    db = get_db()
    cursor = db.cursor()
    
    row = cursor.execute("SELECT * FROM tickets WHERE id=?", (id,)).fetchone()
    if not row:
        return jsonify({"error": "Ticket not found"}), 404
    
    t = dict(row)
    now = time.time() * 1000
    
    log = json.loads(t['activityLog']) if t['activityLog'] else []
    log.append({"timestamp": now, "action": "endorsed", "by": user, "detail": f"Endorsed and assigned to {user}"})
    
    cursor.execute('''
        UPDATE tickets SET status='endorsed', endorsedBy=?, endorsedAt=?, assignedTo=?, updatedAt=?, activityLog=?
        WHERE id=?
    ''', (user, now, user, now, json.dumps(log), id))
    
    notif_id = f"n-{int(now)}-{os.urandom(4).hex()}"
    cursor.execute('INSERT INTO notifications (id, type, ticketId, message, priority, read, createdAt) VALUES (?, ?, ?, ?, ?, 0, ?)',
        (notif_id, 'endorsed', id, f"{user} endorsed {id}", t['priority'], now))
    
    db.commit()
    
    t = dict(cursor.execute("SELECT * FROM tickets WHERE id=?", (id,)).fetchone())
    t['activityLog'] = log
    return jsonify(t)

@app.route('/api/tickets/<id>/assign', methods=['PUT'])
def api_assign_ticket(id):
  user = request.headers.get('X-User', 'Unknown')
  assign_to = request.json.get('assignTo')
  if not assign_to:
    return jsonify({"error": "assignTo is required"}), 400
  if str(assign_to).strip().lower() == 'neutral':
    return jsonify({"error": "Assigning to Neutral is disabled"}), 400

  db = get_db()
  cursor = db.cursor()

  row = cursor.execute("SELECT * FROM tickets WHERE id=?", (id,)).fetchone()
  if not row:
    return jsonify({"error": "Ticket not found"}), 404

  t = dict(row)
  if t['status'] in ['completed', 'cancelled']:
    return jsonify({"error": f"Cannot assign a {t['status']} ticket"}), 400
  now = time.time() * 1000

  next_status = 'assigned' if t['status'] == 'pending' else t['status']
  log = json.loads(t['activityLog']) if t['activityLog'] else []
  detail = f"Assigned to {assign_to}" if not t.get('assignedTo') else f"Reassigned from {t.get('assignedTo')} to {assign_to}"
  log.append({"timestamp": now, "action": "assigned", "by": user, "detail": detail})

  cursor.execute('''
    UPDATE tickets SET assignedTo=?, status=?, updatedAt=?, activityLog=? WHERE id=?
  ''', (assign_to, next_status, now, json.dumps(log), id))

  notif_id = f"n-{int(now)}-{os.urandom(4).hex()}"
  cursor.execute('INSERT INTO notifications (id, type, ticketId, message, priority, read, createdAt) VALUES (?, ?, ?, ?, ?, 0, ?)',
    (notif_id, 'assigned', id, f"{id} assigned to {assign_to}", t['priority'], now))

  db.commit()

  t = dict(cursor.execute("SELECT * FROM tickets WHERE id=?", (id,)).fetchone())
  t['activityLog'] = log
  return jsonify(t)

@app.route('/api/tickets/<id>/status', methods=['PUT'])
def api_update_status(id):
    user = request.headers.get('X-User', 'Unknown')
    new_status = request.json.get('status')
    detail = request.json.get('detail', f"Status changed to {new_status}")
    db = get_db()
    cursor = db.cursor()
    
    row = cursor.execute("SELECT * FROM tickets WHERE id=?", (id,)).fetchone()
    if not row:
        return jsonify({"error": "Ticket not found"}), 404
    
    t = dict(row)
    now = time.time() * 1000
    completed_at = now if new_status == 'completed' else t['completedAt']
    
    log = json.loads(t['activityLog']) if t['activityLog'] else []
    log.append({"timestamp": now, "action": f"status:{new_status}", "by": user, "detail": detail})
    
    cursor.execute('''
        UPDATE tickets SET status=?, updatedAt=?, completedAt=?, activityLog=? WHERE id=?
    ''', (new_status, now, completed_at, json.dumps(log), id))
    
    notif_id = f"n-{int(now)}-{os.urandom(4).hex()}"
    cursor.execute('INSERT INTO notifications (id, type, ticketId, message, priority, read, createdAt) VALUES (?, ?, ?, ?, ?, 0, ?)',
        (notif_id, 'status_change', id, f"{id} is now {new_status.replace('-',' ')}", t['priority'], now))
    
    db.commit()
    
    t = dict(cursor.execute("SELECT * FROM tickets WHERE id=?", (id,)).fetchone())
    t['activityLog'] = log
    return jsonify(t)

@app.route('/api/tickets/<id>/note', methods=['POST'])
def api_add_note(id):
    user = request.headers.get('X-User', 'Unknown')
    note_text = request.json.get('note')
    db = get_db()
    cursor = db.cursor()
    
    row = cursor.execute("SELECT * FROM tickets WHERE id=?", (id,)).fetchone()
    if not row:
        return jsonify({"error": "Ticket not found"}), 404
    
    t = dict(row)
    now = time.time() * 1000
    
    log = json.loads(t['activityLog']) if t['activityLog'] else []
    log.append({"timestamp": now, "action": "note", "by": user, "detail": note_text})
    
    cursor.execute('UPDATE tickets SET updatedAt=?, activityLog=? WHERE id=?', (now, json.dumps(log), id))
    db.commit()
    
    t = dict(cursor.execute("SELECT * FROM tickets WHERE id=?", (id,)).fetchone())
    t['activityLog'] = log
    return jsonify(t)

@app.route('/api/tickets/<id>/tracking', methods=['PUT'])
def api_update_tracking(id):
    tracking_num = request.json.get('trackingNumber')
    db = get_db()
    cursor = db.cursor()
    now = time.time() * 1000
    cursor.execute('UPDATE tickets SET trackingNumber=?, updatedAt=? WHERE id=?', (tracking_num, now, id))
    db.commit()
    return jsonify({"success": True})

@app.route('/api/notifications', methods=['GET'])
def api_get_notifications():
    db = get_db()
    rows = db.execute("SELECT * FROM notifications ORDER BY createdAt DESC").fetchall()
    return jsonify([dict(r) for r in rows])

@app.route('/api/notifications/mark_read', methods=['POST'])
def api_mark_read():
    db = get_db()
    notif_id = request.json.get('id')
    if notif_id:
        db.execute("UPDATE notifications SET read=1 WHERE id=?", (notif_id,))
    else:
        db.execute("UPDATE notifications SET read=1")
    db.commit()
    return jsonify({"success": True})

@app.route('/api/notifications/unread', methods=['GET'])
def api_unread_count():
    db = get_db()
    row = db.execute("SELECT COUNT(*) as count FROM notifications WHERE read=0").fetchone()
    return jsonify({"count": row['count']})


@app.route('/api/users', methods=['GET'])
def api_get_users():
  db = get_db()
  rows = db.execute('''
    SELECT id, fullName, email, role, department, status, mustChangePassword, createdAt, updatedAt, lastLoginAt
    FROM users
    ORDER BY fullName ASC
  ''').fetchall()
  return jsonify([dict(r) for r in rows])


@app.route('/api/users/audit', methods=['GET'])
@require_auth
def api_get_audit_log():
  db = get_db()
  user_id = session.get('user_id')
  user = db.execute('SELECT role FROM users WHERE id = ?', (user_id,)).fetchone()
  if not user or user['role'] != 'manager':
    return jsonify({'error': 'Managers only'}), 403
  rows = db.execute('''
    SELECT id, action, targetUserId, targetUserName, performedById, performedByName, timestamp, detail
    FROM account_audit_log
    ORDER BY timestamp DESC
    LIMIT 200
  ''').fetchall()
  return jsonify([dict(r) for r in rows])


@app.route('/api/users', methods=['POST'])
@require_auth
def api_create_user():
  db = get_db()
  user_id = session.get('user_id')
  user = db.execute('SELECT role FROM users WHERE id = ?', (user_id,)).fetchone()
  if not user or user['role'] != 'manager':
    return jsonify({'error': 'Managers only'}), 403
  
  data = request.json or {}
  full_name = (data.get('fullName') or data.get('username') or '').strip()
  email = (data.get('email') or '').strip().lower()
  role = (data.get('role') or 'operator').strip().lower()
  department = (data.get('department') or '').strip()
  password = (data.get('password') or '').strip()

  if not full_name or not email or not password:
    return jsonify({"error": "fullName, email, and password are required"}), 400
  if role not in ['manager', 'operator', 'requester']:
    return jsonify({"error": "role must be manager, operator, or requester"}), 400

  now = time.time() * 1000
  user_id = f"usr-{int(now)}-{os.urandom(2).hex()}"
  cursor = db.cursor()
  try:
    cursor.execute('''
      INSERT INTO users (id, fullName, email, role, department, status, passwordHash, mustChangePassword, createdAt, updatedAt, lastLoginAt)
      VALUES (?, ?, ?, ?, ?, 'active', ?, 1, ?, ?, NULL)
    ''', (user_id, full_name, email, role, department, hash_password(password), now, now))
    actor_id, actor_name = get_current_user_info()
    log_account_action(db, 'user_created', user_id, full_name, actor_id, actor_name, f'Role: {role}, Dept: {department or "—"}')
    db.commit()
  except sqlite3.IntegrityError:
    return jsonify({"error": "Account with that name or email already exists"}), 409

  row = cursor.execute('''
    SELECT id, fullName, email, role, department, status, mustChangePassword, createdAt, updatedAt, lastLoginAt
    FROM users WHERE id=?
  ''', (user_id,)).fetchone()
  return jsonify(dict(row)), 201


@app.route('/api/users/<id>', methods=['PUT'])
@require_auth
def api_update_user(id):
  db = get_db()
  user_id = session.get('user_id')
  user = db.execute('SELECT role FROM users WHERE id = ?', (user_id,)).fetchone()
  if not user or user['role'] != 'manager':
    return jsonify({'error': 'Managers only'}), 403
  
  data = request.json or {}
  if 'username' in data and 'fullName' not in data:
    data['fullName'] = data.get('username')
  fields = []
  values = []

  for key, col in [('fullName', 'fullName'), ('email', 'email'), ('role', 'role'), ('department', 'department'), ('status', 'status')]:
    if key in data:
      val = data.get(key)
      if key == 'email' and val:
        val = val.strip().lower()
      if key == 'role' and val not in ['manager', 'operator', 'requester']:
        return jsonify({"error": "role must be manager, operator, or requester"}), 400
      if key == 'status' and val not in ['active', 'inactive']:
        return jsonify({"error": "status must be active or inactive"}), 400
      fields.append(f"{col}=?")
      values.append(val)

  if not fields:
    return jsonify({"error": "No valid fields provided"}), 400

  cursor = db.cursor()
  # Fetch target user name for audit before update
  target_row = cursor.execute('SELECT fullName FROM users WHERE id=?', (id,)).fetchone()
  target_name = target_row['fullName'] if target_row else id
  values.extend([time.time() * 1000, id])
  try:
    updated = cursor.execute(f"UPDATE users SET {', '.join(fields)}, updatedAt=? WHERE id=?", tuple(values)).rowcount
    if not updated:
      return jsonify({"error": "User not found"}), 404
    # Determine audit action
    if 'status' in data:
      action = 'user_activated' if data['status'] == 'active' else 'user_deactivated'
    else:
      action = 'user_updated'
    detail = ', '.join(f'{k}={data[k]}' for k in data if k in ['role', 'department', 'status'])
    actor_id, actor_name = get_current_user_info()
    log_account_action(db, action, id, target_name, actor_id, actor_name, detail)
    db.commit()
  except sqlite3.IntegrityError:
    return jsonify({"error": "Account with that name or email already exists"}), 409

  row = cursor.execute('''
    SELECT id, fullName, email, role, department, status, mustChangePassword, createdAt, updatedAt, lastLoginAt
    FROM users WHERE id=?
  ''', (id,)).fetchone()
  return jsonify(dict(row))


@app.route('/api/users/<id>/reset_password', methods=['POST'])
@require_auth
def api_reset_user_password(id):
  db = get_db()
  user_id = session.get('user_id')
  user = db.execute('SELECT role FROM users WHERE id = ?', (user_id,)).fetchone()
  if not user or user['role'] != 'manager':
    return jsonify({'error': 'Managers only'}), 403
  
  data = request.json or {}
  new_password = (data.get('newPassword') or '').strip()
  if not new_password:
    return jsonify({"error": "newPassword is required"}), 400

  cursor = db.cursor()
  target_row = cursor.execute('SELECT fullName FROM users WHERE id=?', (id,)).fetchone()
  if not target_row:
    return jsonify({"error": "User not found"}), 404
  target_name = target_row['fullName']
  updated = cursor.execute('''
    UPDATE users SET passwordHash=?, mustChangePassword=1, updatedAt=? WHERE id=?
  ''', (hash_password(new_password), time.time() * 1000, id)).rowcount
  if not updated:
    return jsonify({"error": "User not found"}), 404
  actor_id, actor_name = get_current_user_info()
  log_account_action(db, 'password_reset', id, target_name, actor_id, actor_name, 'Temporary password set — must change at next login')
  db.commit()
  return jsonify({"success": True})


@app.route('/api/auth/login', methods=['POST'])
def api_login():
  data = request.json or {}
  email = (data.get('email') or '').strip().lower()
  password = (data.get('password') or '').strip()
  if not email or not password:
    return jsonify({"error": "email and password are required"}), 400

  db = get_db()
  row = db.execute('SELECT * FROM users WHERE email=?', (email,)).fetchone()
  if not row:
    return jsonify({"error": "Invalid credentials"}), 401

  user = dict(row)
  if user['status'] != 'active':
    return jsonify({"error": "Account is inactive"}), 403
  if user['passwordHash'] != hash_password(password):
    return jsonify({"error": "Invalid credentials"}), 401

  now = time.time() * 1000
  db.execute('UPDATE users SET lastLoginAt=?, updatedAt=? WHERE id=?', (now, now, user['id']))
  db.commit()
  session['user_id'] = user['id']
  return jsonify({
    "id": user['id'],
    "fullName": user['fullName'],
    "email": user['email'],
    "role": user['role'],
    "department": user['department'],
    "status": user['status'],
    "mustChangePassword": user['mustChangePassword']
  })


@app.route('/api/auth/me', methods=['GET'])
def api_auth_me():
  user_id = session.get('user_id')
  if not user_id:
    return jsonify({"error": "Not authenticated"}), 401
  db = get_db()
  row = db.execute(
    'SELECT id, fullName, email, role, department, status, mustChangePassword FROM users WHERE id=? AND status=?',
    (user_id, 'active')
  ).fetchone()
  if not row:
    session.pop('user_id', None)
    return jsonify({"error": "Not authenticated"}), 401
  return jsonify(dict(row))


@app.route('/api/auth/logout', methods=['POST'])
def api_auth_logout():
  session.pop('user_id', None)
  return jsonify({"success": True})


@app.route('/api/auth/change_password', methods=['POST'])
@require_auth
def api_change_password():
  user_id = session['user_id']
  data = request.json or {}
  current_password = (data.get('currentPassword') or '').strip()
  new_password = (data.get('newPassword') or '').strip()
  if not current_password or not new_password:
    return jsonify({"error": "currentPassword and newPassword are required"}), 400
  if len(new_password) < 8:
    return jsonify({"error": "New password must be at least 8 characters"}), 400

  db = get_db()
  user = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
  if not user or dict(user)['passwordHash'] != hash_password(current_password):
    return jsonify({"error": "Current password is incorrect"}), 401

  now = time.time() * 1000
  db.execute(
    'UPDATE users SET passwordHash=?, mustChangePassword=0, updatedAt=? WHERE id=?',
    (hash_password(new_password), now, user_id)
  )
  db.commit()
  return jsonify({"success": True})


# ============================================================
# FRONTEND HTML/JS (Served by Flask)
# ============================================================
HTML_TEMPLATE = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>TaskFlow — Back Office Endorsement System</title>
<script src="https://cdn.tailwindcss.com"></script>
<link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@300;400;500;600;700&family=Space+Grotesk:wght@400;500;600;700&display=swap" rel="stylesheet">
<link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css" rel="stylesheet">
<script>
tailwind.config = {
  theme: {
    extend: {
      colors: {
        copper: { 50:'#fdf5ef', 100:'#fae8d4', 200:'#f4cda8', 300:'#edac71', 400:'#e48a3c', 500:'#c2703e', 600:'#a85a2a', 700:'#8c4622', 800:'#733a1f', 900:'#5f311c' },
        slate: { 850:'#1a1d2e', 925:'#12141f' }
      },
      fontFamily: { display:['Space Grotesk','sans-serif'], body:['DM Sans','sans-serif'] }
    }
  }
}
</script>
<style>
  :root{--bg:#f5f4f1;--fg:#1c1917;--muted:#78716c;--accent:#c2703e;--card:#ffffff;--border:#e7e5e4;--sidebar:#12141f;--sidebar-hover:#1e2133}
  *{box-sizing:border-box}body{font-family:'DM Sans',sans-serif;background:var(--bg);color:var(--fg);margin:0;overflow:hidden;height:100vh}
  h1,h2,h3,h4,h5{font-family:'Space Grotesk',sans-serif}
  ::-webkit-scrollbar{width:6px}::-webkit-scrollbar-track{background:transparent}::-webkit-scrollbar-thumb{background:#d1d5db;border-radius:3px}
  #sidebar{width:260px;min-width:260px;transition:all .3s ease}#sidebar.collapsed{width:68px;min-width:68px}
  #sidebar.collapsed .nav-label,#sidebar.collapsed .sidebar-title,#sidebar.collapsed .sidebar-subtitle,#sidebar.collapsed .user-info-text{display:none}
  #sidebar.collapsed .nav-item{justify-content:center;padding-left:0;padding-right:0}#sidebar.collapsed .nav-icon{margin-right:0}#sidebar.collapsed .user-section{justify-content:center}
  .nav-item{display:flex;align-items:center;padding:10px 16px;border-radius:8px;cursor:pointer;transition:all .15s ease;color:#a1a8b8;font-size:14px;margin:2px 8px}
  .nav-item:hover{background:var(--sidebar-hover);color:#e2e8f0}.nav-item.active{background:var(--accent);color:white}
  .nav-icon{width:20px;text-align:center;margin-right:12px;font-size:15px}
  #main-content{flex:1;display:flex;flex-direction:column;overflow:hidden}#page-content{flex:1;overflow-y:auto;padding:24px}
  .stat-card{background:var(--card);border-radius:14px;padding:22px;border:1px solid var(--border);transition:all .2s ease;position:relative;overflow:hidden}
  .stat-card:hover{transform:translateY(-2px);box-shadow:0 8px 24px rgba(0,0,0,.06)}
  .ticket-row{background:var(--card);border-radius:10px;padding:14px 18px;border:1px solid var(--border);cursor:pointer;transition:all .15s ease}
  .ticket-row:hover{border-color:var(--accent);box-shadow:0 2px 12px rgba(194,112,62,.1)}
  .badge{padding:3px 10px;border-radius:20px;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.5px;white-space:nowrap}
  .badge-pending{background:#fef3c7;color:#92400e}.badge-assigned{background:#dbeafe;color:#1d4ed8}.badge-endorsed{background:#ede9fe;color:#5b21b6}.badge-in-progress{background:#cffafe;color:#155e75}
  .badge-completed{background:#dcfce7;color:#166534}.badge-cancelled{background:#fee2e2;color:#991b1b}
  .priority-dot{width:8px;height:8px;border-radius:50%;display:inline-block}
  .priority-urgent{background:#ef4444;box-shadow:0 0 6px #ef4444}.priority-high{background:#f97316}.priority-normal{background:#6b7280}.priority-low{background:#9ca3af}
  #notif-panel{position:fixed;top:0;right:-420px;width:420px;height:100vh;background:var(--card);border-left:1px solid var(--border);z-index:100;transition:right .3s ease;box-shadow:-4px 0 24px rgba(0,0,0,.1)}
  #notif-panel.open{right:0}
  .modal-overlay{position:fixed;inset:0;background:rgba(0,0,0,.5);z-index:200;display:none;align-items:center;justify-content:center;backdrop-filter:blur(4px)}
  .modal-overlay.open{display:flex}.modal-content{background:var(--card);border-radius:16px;max-width:720px;width:95%;max-height:90vh;overflow-y:auto;box-shadow:0 24px 48px rgba(0,0,0,.2)}
  #toast-container{position:fixed;bottom:24px;right:24px;z-index:300;display:flex;flex-direction:column;gap:8px}
  .toast{padding:12px 20px;border-radius:10px;color:white;font-size:14px;font-weight:500;transform:translateX(120%);transition:transform .3s ease;display:flex;align-items:center;gap:10px;box-shadow:0 8px 24px rgba(0,0,0,.15);min-width:280px}
  .toast.show{transform:translateX(0)}.toast-success{background:#16a34a}.toast-error{background:#dc2626}.toast-info{background:#0891b2}.toast-warning{background:#d97706}
  @keyframes bellPulse{0%,100%{transform:rotate(0)}10%{transform:rotate(14deg)}20%{transform:rotate(-14deg)}30%{transform:rotate(10deg)}40%{transform:rotate(-8deg)}50%{transform:rotate(0)}}
  .bell-pulse{animation:bellPulse .8s ease}@keyframes stalePulse{0%,100%{opacity:1}50%{opacity:.5}}.stale-indicator{animation:stalePulse 2s ease-in-out infinite}
  @keyframes fadeUp{from{opacity:0;transform:translateY(12px)}to{opacity:1;transform:translateY(0)}}.fade-up{animation:fadeUp .35s ease forwards}
  .form-input{width:100%;padding:10px 14px;border:1.5px solid var(--border);border-radius:8px;font-size:14px;font-family:'DM Sans',sans-serif;transition:border-color .15s ease;background:white}
  .form-input:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px rgba(194,112,62,.12)}
  .form-label{font-size:13px;font-weight:600;color:var(--fg);margin-bottom:4px;display:block}
  .form-select{appearance:none;background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='12' fill='%2378716c' viewBox='0 0 16 16'%3E%3Cpath d='M8 11L3 6h10z'/%3E%3C/svg%3E");background-repeat:no-repeat;background-position:right 12px center;padding-right:36px}
  .timeline-item{position:relative;padding-left:28px;padding-bottom:18px}.timeline-item::before{content:'';position:absolute;left:8px;top:24px;bottom:0;width:2px;background:#e7e5e4}
  .timeline-item:last-child::before{display:none}.timeline-dot{position:absolute;left:2px;top:4px;width:14px;height:14px;border-radius:50%;border:2px solid;background:white}
  .filter-tab{padding:6px 16px;border-radius:20px;font-size:13px;font-weight:500;cursor:pointer;transition:all .15s ease;border:1.5px solid var(--border);background:white;color:var(--muted)}
  .filter-tab:hover{border-color:var(--accent);color:var(--accent)}.filter-tab.active{background:var(--accent);color:white;border-color:var(--accent)}
  .tracking-fields{max-height:0;overflow:hidden;transition:max-height .35s ease,opacity .25s ease;opacity:0}.tracking-fields.visible{max-height:400px;opacity:1}
  .quick-endorse{opacity:0;transition:opacity .15s ease}.ticket-row:hover .quick-endorse{opacity:1}
  .bar-segment{height:8px;border-radius:4px;transition:width .6s ease}
  @media(max-width:768px){#sidebar{position:fixed;z-index:50;height:100vh}#sidebar.collapsed{width:0;min-width:0;overflow:hidden}#notif-panel{width:100%;right:-100%}}
  #login-screen{background:linear-gradient(135deg,#12141f 0%,#1a1d2e 100%)}
  .login-card{box-shadow:0 24px 80px rgba(0,0,0,.5)}
</style>
</head>
<body>

<!-- ===== LOGIN SCREEN ===== -->
<div id="login-screen" class="fixed inset-0 flex items-center justify-center z-50" style="background:linear-gradient(135deg,#12141f 0%,#1a1d2e 100%)">
  <div class="w-full max-w-md px-4">
    <div class="text-center mb-8">
      <div class="w-14 h-14 rounded-2xl bg-copper-500 flex items-center justify-center mx-auto mb-4 shadow-xl"><i class="fas fa-layer-group text-white text-2xl"></i></div>
      <h1 class="font-display text-3xl font-bold text-white">TaskFlow</h1>
      <p class="text-gray-400 mt-1 text-sm">Back Office Endorsement System</p>
    </div>
    <div class="bg-white rounded-2xl p-8 login-card">
      <h2 class="font-display font-bold text-xl text-gray-900 mb-6">Sign in to your account</h2>
      <form id="login-form" onsubmit="App.doLogin(event)" class="space-y-4">
        <div id="login-error" class="hidden bg-red-50 border border-red-200 text-red-700 text-sm px-4 py-3 rounded-lg"></div>
        <div><label class="form-label">Email address</label><input type="email" name="email" class="form-input" placeholder="you@taskflow.local" required autofocus></div>
        <div><label class="form-label">Password</label><input type="password" name="password" class="form-input" placeholder="Enter your password" required></div>
        <button type="submit" id="login-btn" class="w-full bg-copper-500 hover:bg-copper-600 text-white py-3 rounded-lg font-semibold text-sm transition-colors">Sign In</button>
      </form>
      <button type="button" onclick="App.guestLogin()" class="w-full mt-3 bg-gray-100 hover:bg-gray-200 text-gray-900 py-3 rounded-lg font-semibold text-sm transition-colors">Login as Guest</button>
      <p class="text-center text-xs text-gray-400 mt-5">Default password for new accounts: <span class="font-mono font-semibold text-gray-600">welcome123</span></p>
    </div>
  </div>
</div>

<!-- ===== MAIN APP (hidden until authenticated) ===== -->
<div id="app-wrapper" class="flex h-screen" style="display:none">
  <aside id="sidebar" class="bg-slate-925 text-white flex flex-col">
    <div class="p-4 border-b border-white/10"><div class="flex items-center gap-3 px-2"><div class="w-9 h-9 rounded-lg bg-copper-500 flex items-center justify-center flex-shrink-0"><i class="fas fa-layer-group text-white text-sm"></i></div><div><div class="sidebar-title font-display font-bold text-base leading-tight">TaskFlow</div><div class="sidebar-subtitle text-xs text-gray-500">Back Office System</div></div></div></div>
    <nav class="flex-1 py-3 overflow-y-auto">
      <div class="px-4 mb-1"><span class="nav-label text-[10px] uppercase tracking-widest text-gray-600 font-semibold">Main</span></div>
      <div class="nav-item active" data-view="dashboard" onclick="App.navigate('dashboard')"><span class="nav-icon"><i class="fas fa-th-large"></i></span><span class="nav-label">Dashboard</span></div>
      <div class="nav-item" data-view="queue" onclick="App.navigate('queue')"><span class="nav-icon"><i class="fas fa-list-check"></i></span><span class="nav-label">Ticket Queue</span></div>
      <div class="nav-item" data-view="new-request" onclick="App.navigate('new-request')"><span class="nav-icon"><i class="fas fa-plus-circle"></i></span><span class="nav-label">New Request</span></div>
      <div class="px-4 mt-4 mb-1"><span class="nav-label text-[10px] uppercase tracking-widest text-gray-600 font-semibold">Communication</span></div>
      <div class="nav-item" data-view="notifications" onclick="App.navigate('notifications')"><span class="nav-icon"><i class="fas fa-bell"></i></span><span class="nav-label">Notifications</span><span id="nav-notif-badge" class="nav-label ml-auto bg-red-500 text-white text-[10px] font-bold rounded-full w-5 h-5 flex items-center justify-center" style="display:none">0</span></div>
      <div class="px-4 mt-4 mb-1"><span class="nav-label text-[10px] uppercase tracking-widest text-gray-600 font-semibold">Administration</span></div>
      <div id="nav-accounts" class="nav-item" data-view="accounts" onclick="App.navigate('accounts')"><span class="nav-icon"><i class="fas fa-users-cog"></i></span><span class="nav-label">Accounts</span></div>
    </nav>
    <div class="border-t border-white/10 p-3">
      <div class="user-section flex items-center gap-3 px-2 py-2 rounded-lg">
        <div id="user-avatar" class="w-8 h-8 rounded-full bg-copper-600 flex items-center justify-center flex-shrink-0 text-xs font-bold">--</div>
        <div class="user-info-text flex-1 min-w-0">
          <div id="user-display-name" class="text-sm font-semibold text-gray-300 truncate"></div>
          <div id="user-display-role" class="text-[11px] text-gray-500 mt-0.5"></div>
        </div>
        <button onclick="App.doLogout()" title="Sign out" class="user-info-text w-7 h-7 rounded-lg flex items-center justify-center hover:bg-white/10 text-gray-500 hover:text-red-400 transition-colors flex-shrink-0"><i class="fas fa-sign-out-alt text-xs"></i></button>
      </div>
    </div>
  </aside>

  <main id="main-content">
    <header class="flex items-center justify-between px-6 py-3 bg-white border-b border-gray-200 flex-shrink-0">
      <div class="flex items-center gap-4">
        <button onclick="App.toggleSidebar()" class="text-gray-500 hover:text-gray-800 transition-colors" aria-label="Toggle sidebar"><i class="fas fa-bars text-lg"></i></button>
        <div class="relative"><i class="fas fa-search absolute left-3 top-1/2 -translate-y-1/2 text-gray-400 text-sm"></i><input id="global-search" type="text" placeholder="Search tickets..." class="form-input pl-9 py-2 text-sm w-64" oninput="App.handleSearch(this.value)" aria-label="Search tickets"></div>
      </div>
      <div class="flex items-center gap-3">
        <button id="notif-bell" onclick="App.toggleNotifPanel()" class="w-9 h-9 rounded-lg flex items-center justify-center text-gray-400 hover:bg-gray-100 transition-colors relative" aria-label="Open notifications"><i class="fas fa-bell text-sm"></i><span id="notif-badge" class="absolute -top-1 -right-1 bg-red-500 text-white text-[10px] font-bold rounded-full w-5 h-5 flex items-center justify-center" style="display:none">0</span></button>
      </div>
    </header>
    <div id="page-content"></div>
  </main>
</div>
<!-- end #app-wrapper -->

<!-- Change Password Modal -->
<div id="change-password-modal" class="modal-overlay">
  <div class="modal-content max-w-md">
    <div class="p-6">
      <h2 class="font-display text-xl font-bold mb-1">Change Your Password</h2>
      <p class="text-sm text-gray-500 mb-5" id="change-pw-reason">You must set a new password before continuing.</p>
      <form id="change-password-form" onsubmit="App.submitChangePassword(event)" class="space-y-4">
        <div><label class="form-label">Current Password</label><input type="password" name="currentPassword" class="form-input" required></div>
        <div><label class="form-label">New Password</label><input type="password" name="newPassword" class="form-input" required minlength="8"></div>
        <div><label class="form-label">Confirm New Password</label><input type="password" name="confirmPassword" class="form-input" required minlength="8"></div>
        <div id="change-pw-error" class="hidden bg-red-50 border border-red-200 text-red-700 text-sm px-4 py-3 rounded-lg"></div>
        <div class="flex gap-3">
          <button type="submit" class="flex-1 bg-copper-500 hover:bg-copper-600 text-white py-2.5 rounded-lg font-semibold text-sm">Update Password</button>
          <button type="button" id="skip-pw-change" onclick="App.closeChangePasswordModal()" class="px-4 py-2.5 rounded-lg font-semibold text-sm bg-gray-100 hover:bg-gray-200 text-gray-700">Skip for now</button>
        </div>
      </form>
    </div>
  </div>
</div>

<div id="notif-panel">
  <div class="flex items-center justify-between p-4 border-b border-gray-200"><h3 class="font-display font-bold text-lg">Notifications</h3><div class="flex items-center gap-2"><button onclick="App.markAllNotifsRead()" class="text-xs text-copper-500 hover:text-copper-700 font-semibold">Mark all read</button><button onclick="App.toggleNotifPanel()" class="w-8 h-8 rounded-lg flex items-center justify-center hover:bg-gray-100 text-gray-500" aria-label="Close notifications"><i class="fas fa-times"></i></button></div></div>
  <div id="notif-list" class="overflow-y-auto" style="height:calc(100vh - 65px)"></div>
</div>

<div id="ticket-modal" class="modal-overlay" onclick="if(event.target===this)App.closeTicketModal()"><div class="modal-content" id="ticket-modal-content"></div></div>
<div id="toast-container"></div>

<script>
const API={
  async request(url, opts={}){
    opts.credentials='same-origin';
    opts.headers={'Content-Type':'application/json','X-User':App.currentUser,...(opts.headers||{})};
    const res=await fetch(url,opts);
    if(!res.ok)throw new Error((await res.json()).error||'Request failed');
    return res.json();
  },
  getTickets(){return this.request('/api/tickets')},
  getTicket(id){return this.request(`/api/tickets/${id}`)},
  createTicket(data){return this.request('/api/tickets',{method:'POST',body:JSON.stringify(data)})},
  endorseTicket(id){return this.request(`/api/tickets/${id}/endorse`,{method:'PUT'})},
  assignTicket(id,assignTo){return this.request(`/api/tickets/${id}/assign`,{method:'PUT',body:JSON.stringify({assignTo})})},
  updateStatus(id,status,detail){return this.request(`/api/tickets/${id}/status`,{method:'PUT',body:JSON.stringify({status,detail})})},
  addNote(id,note){return this.request(`/api/tickets/${id}/note`,{method:'POST',body:JSON.stringify({note})})},
  updateTracking(id,trackingNumber){return this.request(`/api/tickets/${id}/tracking`,{method:'PUT',body:JSON.stringify({trackingNumber})})},
  getNotifications(){return this.request('/api/notifications')},
  markNotifRead(id){return this.request('/api/notifications/mark_read',{method:'POST',body:JSON.stringify({id})})},
  markAllNotifsRead(){return this.request('/api/notifications/mark_read',{method:'POST',body:JSON.stringify({})})},
  getUnreadCount(){return this.request('/api/notifications/unread')},
  getUsers(){return this.request('/api/users')},
  createUser(data){return this.request('/api/users',{method:'POST',body:JSON.stringify(data)})},
  updateUser(id,data){return this.request(`/api/users/${id}`,{method:'PUT',body:JSON.stringify(data)})},
  resetUserPassword(id,newPassword){return this.request(`/api/users/${id}/reset_password`,{method:'POST',body:JSON.stringify({newPassword})})},
  getAuditLog(){return this.request('/api/users/audit')},
  login(email,password){return this.request('/api/auth/login',{method:'POST',body:JSON.stringify({email,password})})},
  logout(){return this.request('/api/auth/logout',{method:'POST'})},
  me(){return this.request('/api/auth/me')},
  changePassword(currentPassword,newPassword){return this.request('/api/auth/change_password',{method:'POST',body:JSON.stringify({currentPassword,newPassword})})}
};

const App={
  currentView:'dashboard',currentUser:'',session:null,users:[],filters:{status:'all',type:'all',priority:'all',search:''},sortBy:'newest',pollInterval:null,_accountsTab:'users',

  async init(){
    // Restore session from server; show login if not authenticated
    try{
      const me=await API.me();
      this.session=me;
      this.currentUser=me.fullName;
    }catch(e){
      this.showLoginScreen();
      return;
    }
    await this._initApp();
  },

  async _initApp(){
    await this.loadUsers();
    this.updateUserDisplay();
    this.navigate('dashboard');
    this.startPolling();
    this.updateNotifBadge();
    document.addEventListener('keydown',(e)=>{if(e.ctrlKey&&e.key==='k'){e.preventDefault();document.getElementById('global-search').focus()}if(e.key==='Escape'){this.closeTicketModal();this.closeNotifPanel()}});
    if(this.session&&this.session.mustChangePassword){
      setTimeout(()=>this.showChangePasswordModal(true),300);
    }
  },

  // ===== AUTH =====
  showLoginScreen(){
    document.getElementById('app-wrapper').style.display='none';
    document.getElementById('login-screen').style.display='flex';
  },
  hideLoginScreen(){
    document.getElementById('login-screen').style.display='none';
    document.getElementById('app-wrapper').style.display='flex';
  },
  async doLogin(e){
    e.preventDefault();
    const fd=new FormData(e.target);
    const errEl=document.getElementById('login-error');
    const btn=document.getElementById('login-btn');
    errEl.classList.add('hidden');btn.disabled=true;btn.textContent='Signing in...';
    try{
      const me=await API.login(fd.get('email'),fd.get('password'));
      this.session=me;this.currentUser=me.fullName;
      this.hideLoginScreen();
      await this._initApp();
    }catch(err){
      errEl.textContent=err.message||'Login failed';errEl.classList.remove('hidden');
    }finally{btn.disabled=false;btn.textContent='Sign In';}
  },
  async guestLogin(){
    const errEl=document.getElementById('login-error');
    errEl.classList.add('hidden');
    try{
      const me=await API.login('guest@taskflow.local','guest');
      this.session=me;this.currentUser=me.fullName;
      this.hideLoginScreen();
      await this._initApp();
    }catch(err){
      errEl.textContent=err.message||'Guest login failed';errEl.classList.remove('hidden');
    }
  },
  async doLogout(){
    try{await API.logout();}catch(e){}
    this.session=null;this.currentUser='';this.users=[];
    if(this.pollInterval){clearInterval(this.pollInterval);this.pollInterval=null;}
    this.showLoginScreen();
    const lf=document.getElementById('login-form');if(lf)lf.reset();
    document.getElementById('login-error')?.classList.add('hidden');
  },
  canDo(action){
    const role=this.session?.role;if(!role)return false;
    const perms={endorse:['manager','operator'],assign:['manager','operator'],changeStatus:['manager','operator'],manageAccounts:['manager'],viewAudit:['manager']};
    return(perms[action]||[]).includes(role);
  },
  updateUserDisplay(){
    const user=this.session;if(!user)return;
    const initials=user.fullName.split(' ').map(w=>w[0]).join('').slice(0,2).toUpperCase();
    const av=document.getElementById('user-avatar');const nm=document.getElementById('user-display-name');const rl=document.getElementById('user-display-role');
    if(av)av.textContent=initials;if(nm)nm.textContent=user.fullName;if(rl)rl.textContent=`${user.role} \u00b7 ${user.department||'No dept'}`;
    const accNav=document.getElementById('nav-accounts');
    if(accNav)accNav.style.display=this.canDo('manageAccounts')?'':'none';
  },
  showChangePasswordModal(required=false){
    const modal=document.getElementById('change-password-modal');if(!modal)return;
    document.getElementById('change-pw-reason').textContent=required?'Your account has a temporary password. Please set a new password before continuing.':'Choose a new password.';
    const skip=document.getElementById('skip-pw-change');if(skip)skip.style.display=required?'none':'';
    modal.classList.add('open');
  },
  closeChangePasswordModal(){document.getElementById('change-password-modal')?.classList.remove('open');},
  async submitChangePassword(e){
    e.preventDefault();
    const fd=new FormData(e.target);const errEl=document.getElementById('change-pw-error');errEl.classList.add('hidden');
    const np=fd.get('newPassword');const cp=fd.get('confirmPassword');
    if(np!==cp){errEl.textContent='New passwords do not match';errEl.classList.remove('hidden');return;}
    if(np.length<8){errEl.textContent='Password must be at least 8 characters';errEl.classList.remove('hidden');return;}
    try{
      await API.changePassword(fd.get('currentPassword'),np);
      if(this.session)this.session.mustChangePassword=0;
      this.closeChangePasswordModal();e.target.reset();this.toast('Password updated successfully','success');
    }catch(err){errEl.textContent=err.message||'Failed';errEl.classList.remove('hidden');}
  },

  navigate(view){
    if(view==='accounts'&&!this.canDo('manageAccounts')){this.toast('Account management is restricted to managers','warning');return;}
    this.currentView=view;document.querySelectorAll('.nav-item').forEach(n=>n.classList.toggle('active',n.dataset.view===view));this.render()
  },
  
  async render(){
    const c=document.getElementById('page-content');
    switch(this.currentView){
      case'dashboard':c.innerHTML=await this.renderDashboard();break;case'queue':c.innerHTML=await this.renderQueue();break;
      case'new-request':c.innerHTML=this.renderNewRequest();break;case'notifications':c.innerHTML=await this.renderNotificationsPage();break;
      case'accounts':c.innerHTML=await this.renderAccounts();break;
    }
    this.bindEvents();
  },

  // =========== DASHBOARD ===========
  async renderDashboard(){
    const tickets=await API.getTickets();const now=Date.now(),h=3600000;const todayStart=new Date();todayStart.setHours(0,0,0,0);const todayMs=todayStart.getTime();
    const counts={pending:0,assigned:0,endorsed:0,'in-progress':0,completed:0,cancelled:0};tickets.forEach(t=>{if(counts[t.status]!==undefined)counts[t.status]++});
    const urgentPending=tickets.filter(t=>t.status==='pending'&&t.priority==='urgent');
    const staleTickets=tickets.filter(t=>(['pending','assigned'].includes(t.status)&&(now-t.createdAt)>4*h)||(t.status==='in-progress'&&(now-t.updatedAt)>24*h));
    const myTickets=tickets.filter(t=>t.assignedTo===this.currentUser&&['pending','assigned','endorsed','in-progress'].includes(t.status));
    const myCompleted=tickets.filter(t=>t.assignedTo===this.currentUser&&t.status==='completed'&&t.completedAt&&t.completedAt>=todayMs);
    const todayCreated=tickets.filter(t=>t.createdAt>=todayMs);
    const prioCounts={urgent:0,high:0,normal:0,low:0};tickets.filter(t=>['pending','assigned','endorsed','in-progress'].includes(t.status)).forEach(t=>prioCounts[t.priority]=(prioCounts[t.priority]||0)+1);
    const activeTotal=Object.values(prioCounts).reduce((a,b)=>a+b,0)||1;
    const printingActive=tickets.filter(t=>t.type==='printing'&&['pending','assigned','endorsed','in-progress'].includes(t.status)).length;
    const otherActive=tickets.filter(t=>t.type==='other'&&['pending','assigned','endorsed','in-progress'].includes(t.status)).length;
    const facMap={};tickets.filter(t=>['pending','assigned','endorsed','in-progress'].includes(t.status)).forEach(t=>{facMap[t.facility]=(facMap[t.facility]||0)+1});
    const completedWithTimes=tickets.filter(t=>t.status==='completed'&&t.endorsedAt&&t.completedAt);
    const avgTurnaround=completedWithTimes.length?completedWithTimes.reduce((s,t)=>s+(t.completedAt-t.endorsedAt),0)/completedWithTimes.length/(h*1000):0;

    return `
    <div class="max-w-7xl mx-auto">
      <div class="flex items-end justify-between mb-6"><div><h1 class="font-display text-2xl font-bold text-gray-900">Welcome back, ${this.currentUser.split(' ')[0]}</h1><p class="text-sm text-gray-500 mt-1">${new Date().toLocaleDateString(undefined,{weekday:'long',month:'long',day:'numeric',year:'numeric'})}</p></div><button onclick="App.navigate('new-request')" class="bg-copper-500 hover:bg-copper-600 text-white px-5 py-2.5 rounded-lg font-semibold text-sm transition-colors flex items-center gap-2"><i class="fas fa-plus text-xs"></i> New Request</button></div>
      ${urgentPending.length?`<div class="bg-red-50 border border-red-200 rounded-xl p-4 mb-4 flex items-center gap-3 fade-up"><div class="w-10 h-10 rounded-full bg-red-100 flex items-center justify-center flex-shrink-0 stale-indicator"><i class="fas fa-exclamation-triangle text-red-500"></i></div><div class="flex-1"><div class="font-semibold text-red-800 text-sm">${urgentPending.length} Urgent Request${urgentPending.length>1?'s':''} Pending</div><div class="text-red-600 text-xs mt-0.5">${urgentPending.map(t=>t.id+' from '+t.requester).join(', ')}</div></div><button onclick="App.filters={status:'pending',type:'all',priority:'urgent',search:''};App.navigate('queue')" class="bg-red-500 hover:bg-red-600 text-white px-4 py-2 rounded-lg text-xs font-semibold transition-colors">View Urgent</button></div>`:''}
      ${staleTickets.length>urgentPending.length?`<div class="bg-amber-50 border border-amber-200 rounded-xl p-4 mb-4 flex items-center gap-3 fade-up"><div class="w-10 h-10 rounded-full bg-amber-100 flex items-center justify-center flex-shrink-0 stale-indicator"><i class="fas fa-clock text-amber-500"></i></div><div class="flex-1"><div class="font-semibold text-amber-800 text-sm">${staleTickets.length} Stale Ticket${staleTickets.length>1?'s':''}</div><div class="text-amber-600 text-xs mt-0.5">Pending/Assigned >4h or in-progress >24h</div></div><button onclick="App.navigate('queue')" class="bg-amber-500 hover:bg-amber-600 text-white px-4 py-2 rounded-lg text-xs font-semibold transition-colors">View Queue</button></div>`:''}
      <div class="grid grid-cols-2 lg:grid-cols-5 gap-4 mb-6">
        <div class="stat-card"><div style="background:#f59e0b" class="absolute top-0 left-0 right-0 h-[3px] rounded-t-xl"></div><div class="flex items-center justify-between mb-3"><div class="w-10 h-10 rounded-xl bg-amber-100 flex items-center justify-center"><i class="fas fa-inbox text-amber-600"></i></div><div class="flex items-center gap-1 text-xs text-amber-600 font-semibold">${todayCreated.length>0?'<i class="fas fa-arrow-up text-[10px]"></i> '+todayCreated.length+' today':''}</div></div><div class="font-display text-3xl font-bold text-gray-900">${counts.pending}</div><div class="text-xs text-gray-500 mt-1">Pending endorsement</div></div>
        <div class="stat-card"><div style="background:#2563eb" class="absolute top-0 left-0 right-0 h-[3px] rounded-t-xl"></div><div class="flex items-center justify-between mb-3"><div class="w-10 h-10 rounded-xl bg-blue-100 flex items-center justify-center"><i class="fas fa-user-check text-blue-600"></i></div></div><div class="font-display text-3xl font-bold text-gray-900">${counts.assigned}</div><div class="text-xs text-gray-500 mt-1">Assigned, awaiting endorsement</div></div>
        <div class="stat-card"><div style="background:#8b5cf6" class="absolute top-0 left-0 right-0 h-[3px] rounded-t-xl"></div><div class="flex items-center justify-between mb-3"><div class="w-10 h-10 rounded-xl bg-violet-100 flex items-center justify-center"><i class="fas fa-check-circle text-violet-600"></i></div></div><div class="font-display text-3xl font-bold text-gray-900">${counts.endorsed}</div><div class="text-xs text-gray-500 mt-1">Endorsed, awaiting start</div></div>
        <div class="stat-card"><div style="background:#0891b2" class="absolute top-0 left-0 right-0 h-[3px] rounded-t-xl"></div><div class="flex items-center justify-between mb-3"><div class="w-10 h-10 rounded-xl bg-cyan-100 flex items-center justify-center"><i class="fas fa-spinner text-cyan-600"></i></div></div><div class="font-display text-3xl font-bold text-gray-900">${counts['in-progress']}</div><div class="text-xs text-gray-500 mt-1">Currently in progress</div></div>
        <div class="stat-card"><div style="background:#16a34a" class="absolute top-0 left-0 right-0 h-[3px] rounded-t-xl"></div><div class="flex items-center justify-between mb-3"><div class="w-10 h-10 rounded-xl bg-green-100 flex items-center justify-center"><i class="fas fa-check-double text-green-600"></i></div><div class="flex items-center gap-1 text-xs text-green-600 font-semibold">${myCompleted.length>0?'<i class="fas fa-user text-[10px]"></i> '+myCompleted.length+' by you':''}</div></div><div class="font-display text-3xl font-bold text-gray-900">${counts.completed}</div><div class="text-xs text-gray-500 mt-1">Completed overall</div></div>
      </div>
      <div class="grid lg:grid-cols-3 gap-5">
        <div class="lg:col-span-2 space-y-5">
          <div class="bg-white rounded-xl border border-gray-200 overflow-hidden"><div class="px-5 py-4 border-b border-gray-100 flex items-center justify-between"><div><h2 class="font-display font-bold text-base">My Assignments</h2><p class="text-xs text-gray-400 mt-0.5">${myTickets.length} ticket${myTickets.length!==1?'s':''} assigned to you</p></div><button onclick="App.navigate('queue')" class="text-xs text-copper-500 hover:text-copper-700 font-semibold">View All Queue</button></div>
          ${myTickets.length===0?'<div class="p-8 text-center text-gray-400 text-sm"><i class="fas fa-coffee text-2xl mb-2 block text-amber-300"></i>All caught up — no active assignments right now.</div>':''}
          <div class="divide-y divide-gray-50">${myTickets.map(t=>{const isStale=(t.status==='pending'&&(now-t.createdAt)>4*h)||(t.status==='in-progress'&&(now-t.updatedAt)>24*h);const mailingLabel={regular:'Regular','mailing-book':'Mailing Book','tracking-number':'Tracking'}[t.mailingType]||'';return `<div class="flex items-center gap-3 px-5 py-3 hover:bg-gray-50/50 cursor-pointer transition-colors" onclick="App.openTicket('${t.id}')"><div class="w-9 h-9 rounded-lg ${t.status==='pending'?'bg-amber-50':'bg-gray-50'} flex items-center justify-center flex-shrink-0"><i class="fas ${t.type==='printing'?'fa-print':'fa-folder-open'} text-sm ${t.status==='pending'?'text-amber-500':'text-gray-400'}"></i></div><div class="flex-1 min-w-0"><div class="flex items-center gap-2"><span class="font-semibold text-sm">${t.id}</span><span class="priority-dot priority-${t.priority}"></span>${isStale?'<span class="stale-indicator text-[10px] text-amber-600 font-bold bg-amber-50 px-1.5 py-0.5 rounded">STALE</span>':''}</div><div class="text-xs text-gray-500 truncate">${t.type==='printing'?(t.filePath||'').split('/').pop()+' — '+mailingLabel:(t.description||'').substring(0,50)+'...'}</div></div><div class="flex items-center gap-2 flex-shrink-0"><span class="badge badge-${t.status}">${t.status.replace('-',' ')}</span>${t.status==='pending'?`<button onclick="event.stopPropagation();App.endorseTicket('${t.id}')" class="quick-endorse bg-violet-500 hover:bg-violet-600 text-white px-3 py-1.5 rounded-md text-[11px] font-semibold transition-colors">Endorse</button>`:''}</div></div>`;}).join('')}</div></div>
          <div class="bg-white rounded-xl border border-gray-200 overflow-hidden"><div class="px-5 py-4 border-b border-gray-100"><h2 class="font-display font-bold text-base">Recent Activity</h2></div><div class="p-4 space-y-3 max-h-64 overflow-y-auto">${this.renderRecentActivity(tickets)}</div></div>
        </div>
        <div class="space-y-5">
          <div class="bg-white rounded-xl border border-gray-200 p-5"><h3 class="font-display font-bold text-sm mb-3">Active Priority Breakdown</h3><div class="space-y-3">${[['urgent','Urgent','#ef4444',prioCounts.urgent],['high','High','#f97316',prioCounts.high],['normal','Normal','#6b7280',prioCounts.normal],['low','Low','#9ca3af',prioCounts.low]].map(([k,l,c,v])=>`<div><div class="flex justify-between text-xs mb-1"><span class="font-medium text-gray-600">${l}</span><span class="font-semibold text-gray-800">${v}</span></div><div class="w-full bg-gray-100 rounded-full h-2"><div class="bar-segment" style="width:${Math.max((v/activeTotal)*100,0)}%;background:${c}"></div></div></div>`).join('')}</div></div>
          <div class="bg-white rounded-xl border border-gray-200 p-5"><h3 class="font-display font-bold text-sm mb-3">Active by Type</h3><div class="flex gap-3"><div class="flex-1 bg-amber-50 rounded-lg p-3 text-center"><i class="fas fa-print text-amber-500 mb-1"></i><div class="font-display text-xl font-bold">${printingActive}</div><div class="text-[10px] text-gray-500 font-medium">Printing</div></div><div class="flex-1 bg-blue-50 rounded-lg p-3 text-center"><i class="fas fa-folder-open text-blue-500 mb-1"></i><div class="font-display text-xl font-bold">${otherActive}</div><div class="text-[10px] text-gray-500 font-medium">Other</div></div></div></div>
          <div class="bg-white rounded-xl border border-gray-200 p-5"><h3 class="font-display font-bold text-sm mb-3">Facility Load</h3><div class="space-y-2">${Object.entries(facMap).sort((a,b)=>b[1]-a[1]).map(([f,v])=>`<div class="flex items-center justify-between text-xs"><span class="text-gray-600 font-medium truncate mr-2">${f}</span><div class="flex items-center gap-2"><div class="w-20 bg-gray-100 rounded-full h-1.5"><div class="h-1.5 rounded-full bg-copper-400" style="width:${Math.min((v/activeTotal)*100,100)}%"></div></div><span class="font-semibold text-gray-800 w-4 text-right">${v}</span></div></div>`).join('')}</div></div>
          ${avgTurnaround>0?`<div class="bg-white rounded-xl border border-gray-200 p-5"><h3 class="font-display font-bold text-sm mb-1">Avg. Turnaround</h3><div class="font-display text-2xl font-bold text-copper-600">${avgTurnaround.toFixed(1)}h</div><div class="text-[10px] text-gray-400">Endorse to completion</div></div>`:''}
        </div>
      </div>
    </div>`;
  },

  renderRecentActivity(tickets){
    const activities=[];tickets.forEach(t=>t.activityLog.forEach(a=>activities.push({...a,ticketId:t.id,ticketType:t.type})));activities.sort((a,b)=>b.timestamp-a.timestamp);
    const recent=activities.slice(0,8);if(!recent.length)return'<div class="text-sm text-gray-400 text-center py-4">No activity yet</div>';
    const iconMap={created:'fa-plus-circle text-copper-500',endorsed:'fa-check-circle text-violet-500','status:in-progress':'fa-spinner text-cyan-500','status:completed':'fa-check-double text-green-500',note:'fa-comment text-gray-400',assigned:'fa-user-plus text-blue-500'};
    return recent.map(a=>{const icon=iconMap[a.action]||'fa-circle text-gray-300';return`<div class="flex items-start gap-3"><div class="w-7 h-7 rounded-full bg-gray-50 flex items-center justify-center flex-shrink-0 mt-0.5"><i class="fas ${icon} text-xs"></i></div><div class="flex-1 min-w-0"><div class="text-xs text-gray-700"><span class="font-semibold">${a.by}</span> ${a.detail}</div><div class="text-[10px] text-gray-400 mt-0.5">${this.timeAgo(a.timestamp)} &middot; <span class="text-copper-500 cursor-pointer" onclick="App.openTicket('${a.ticketId}')">${a.ticketId}</span></div></div></div>`;}).join('');
  },

  // =========== TICKET QUEUE ===========
  async renderQueue(){
    const tickets=await API.getTickets();let filtered=[...tickets];
    if(this.filters.status!=='all')filtered=filtered.filter(t=>t.status===this.filters.status);
    if(this.filters.type!=='all')filtered=filtered.filter(t=>t.type===this.filters.type);
    if(this.filters.priority!=='all')filtered=filtered.filter(t=>t.priority===this.filters.priority);
    if(this.filters.search){const s=this.filters.search.toLowerCase();filtered=filtered.filter(t=>t.id.toLowerCase().includes(s)||t.requester.toLowerCase().includes(s)||t.facility.toLowerCase().includes(s)||(t.filePath||'').toLowerCase().includes(s)||(t.description||'').toLowerCase().includes(s));}
    if(this.sortBy==='newest')filtered.sort((a,b)=>b.createdAt-a.createdAt);else if(this.sortBy==='oldest')filtered.sort((a,b)=>a.createdAt-b.createdAt);else if(this.sortBy==='priority')filtered.sort((a,b)=>{const o={urgent:0,high:1,normal:2,low:3};return(o[a.priority]||3)-(o[b.priority]||3)});else if(this.sortBy==='facility')filtered.sort((a,b)=>a.facility.localeCompare(b.facility));
    const statusCounts={all:tickets.length,pending:tickets.filter(t=>t.status==='pending').length,assigned:tickets.filter(t=>t.status==='assigned').length,endorsed:tickets.filter(t=>t.status==='endorsed').length,'in-progress':tickets.filter(t=>t.status==='in-progress').length,completed:tickets.filter(t=>t.status==='completed').length,cancelled:tickets.filter(t=>t.status==='cancelled').length};
    const now=Date.now(),h=3600000;

    return `
    <div class="max-w-7xl mx-auto">
      <div class="flex items-end justify-between mb-5"><div><h1 class="font-display text-2xl font-bold text-gray-900">Ticket Queue</h1><p class="text-sm text-gray-500 mt-1">${filtered.length} of ${tickets.length} tickets</p></div><button onclick="App.navigate('new-request')" class="bg-copper-500 hover:bg-copper-600 text-white px-5 py-2.5 rounded-lg font-semibold text-sm transition-colors flex items-center gap-2"><i class="fas fa-plus text-xs"></i> New Request</button></div>
      <div class="flex flex-wrap gap-2 mb-4">${['all','pending','assigned','endorsed','in-progress','completed','cancelled'].map(s=>{const icons={all:'fa-layer-group',pending:'fa-inbox',assigned:'fa-user-check',endorsed:'fa-check-circle','in-progress':'fa-spinner',completed:'fa-check-double',cancelled:'fa-ban'};return`<button class="filter-tab ${this.filters.status===s?'active':''}" onclick="App.filters.status='${s}';App.render()"><i class="fas ${icons[s]} text-[10px] mr-1"></i>${s==='all'?'All':s.replace('-',' ').replace(/\b\w/g,c=>c.toUpperCase())} <span class="ml-1 opacity-70">${statusCounts[s]||0}</span></button>`;}).join('')}</div>
      <div class="flex flex-wrap items-center gap-3 mb-4 bg-white rounded-xl border border-gray-200 px-4 py-3">
        <div class="flex items-center gap-2"><span class="text-[10px] uppercase tracking-wider text-gray-400 font-semibold">Filter</span><select class="form-input form-select py-1.5 text-xs w-32" onchange="App.filters.type=this.value;App.render()"><option value="all" ${this.filters.type==='all'?'selected':''}>All Types</option><option value="printing" ${this.filters.type==='printing'?'selected':''}>Printing</option><option value="other" ${this.filters.type==='other'?'selected':''}>Other</option></select><select class="form-input form-select py-1.5 text-xs w-32" onchange="App.filters.priority=this.value;App.render()"><option value="all" ${this.filters.priority==='all'?'selected':''}>All Priority</option><option value="urgent" ${this.filters.priority==='urgent'?'selected':''}>Urgent</option><option value="high" ${this.filters.priority==='high'?'selected':''}>High</option><option value="normal" ${this.filters.priority==='normal'?'selected':''}>Normal</option><option value="low" ${this.filters.priority==='low'?'selected':''}>Low</option></select></div>
        <div class="h-5 w-px bg-gray-200 hidden sm:block"></div>
        <div class="flex items-center gap-2"><span class="text-[10px] uppercase tracking-wider text-gray-400 font-semibold">Sort</span><select class="form-input form-select py-1.5 text-xs w-32" onchange="App.sortBy=this.value;App.render()"><option value="newest" ${this.sortBy==='newest'?'selected':''}>Newest First</option><option value="oldest" ${this.sortBy==='oldest'?'selected':''}>Oldest First</option><option value="priority" ${this.sortBy==='priority'?'selected':''}>By Priority</option><option value="facility" ${this.sortBy==='facility'?'selected':''}>By Facility</option></select></div>
        <button onclick="App.filters={status:'all',type:'all',priority:'all',search:''};App.sortBy='newest';document.getElementById('global-search').value='';App.render()" class="text-[11px] text-copper-500 hover:text-copper-700 font-semibold ml-auto">Clear All</button>
      </div>
      <div class="space-y-2">
        ${filtered.length===0?'<div class="text-center py-16 text-gray-400 bg-white rounded-xl border border-gray-200"><i class="fas fa-search text-3xl mb-3 block"></i><p class="text-sm">No tickets match your filters</p></div>':''}
        ${filtered.map(t=>{const isStale=(['pending','assigned'].includes(t.status)&&(now-t.createdAt)>4*h)||(t.status==='in-progress'&&(now-t.updatedAt)>24*h);const typeIcon=t.type==='printing'?'fa-print':'fa-folder-open';const typeLabel=t.type==='printing'?'Printing':(t.category||'Other').replace('-',' ').replace(/\b\w/g,c=>c.toUpperCase());const mailingLabel=t.type==='printing'?' &middot; '+({regular:'Regular','mailing-book':'Mailing Book','tracking-number':'Tracking'}[t.mailingType]||''):'';const summary=t.type==='printing'?(t.filePath||'').split('/').pop():(t.description||'').substring(0,55)+'...';return `<div class="ticket-row flex items-center gap-3" onclick="App.openTicket('${t.id}')"><div class="flex items-center gap-3 min-w-0 flex-1"><div class="w-10 h-10 rounded-lg ${t.status==='pending'?'bg-amber-50':t.status==='assigned'?'bg-blue-50':t.status==='in-progress'?'bg-cyan-50':t.status==='endorsed'?'bg-violet-50':'bg-gray-50'} flex items-center justify-center flex-shrink-0"><i class="fas ${typeIcon} text-sm ${t.status==='pending'?'text-amber-500':t.status==='assigned'?'text-blue-500':t.status==='in-progress'?'text-cyan-500':t.status==='endorsed'?'text-violet-500':'text-gray-400'}"></i></div><div class="min-w-0"><div class="flex items-center gap-2 flex-wrap"><span class="font-semibold text-sm text-gray-900">${t.id}</span><span class="priority-dot priority-${t.priority}" title="${t.priority}"></span>${isStale?'<span class="stale-indicator text-[10px] text-amber-600 font-bold bg-amber-50 px-1.5 py-0.5 rounded">STALE</span>':''}<span class="text-[11px] text-gray-400 hidden sm:inline">${typeLabel}${mailingLabel}</span></div><div class="text-xs text-gray-500 truncate flex items-center gap-1.5">${summary}${t.type==='printing'&&t.filePath?`<button title="Copy file path" onclick="event.stopPropagation();App.copyText('${this.escapeJsString(t.filePath)}','File path copied')" class="text-gray-400 hover:text-copper-600 transition-colors" aria-label="Copy file path"><i class="fas fa-copy text-[11px]"></i></button>`:''}</div></div></div><div class="text-xs text-gray-500 w-24 flex-shrink-0 hidden md:block"><div class="font-medium text-gray-700">${t.requester}</div><div class="text-[10px] text-gray-400">${t.requesterDept||''}</div></div><div class="text-xs text-gray-500 w-24 flex-shrink-0 hidden lg:block">${t.facility}</div><div class="flex items-center gap-2 flex-shrink-0"><span class="badge badge-${t.status}">${t.status.replace('-',' ')}</span>${['pending','assigned'].includes(t.status)?`<button onclick="event.stopPropagation();App.endorseTicket('${t.id}')" class="quick-endorse ${this.canDo('endorse')?'':'hidden'} bg-violet-500 hover:bg-violet-600 text-white px-3 py-1.5 rounded-md text-[11px] font-semibold transition-colors whitespace-nowrap">Endorse</button>`:''}</div><div class="text-[11px] text-gray-400 w-16 flex-shrink-0 text-right">${this.timeAgo(t.createdAt)}</div><i class="fas fa-chevron-right text-gray-200 text-xs flex-shrink-0"></i></div>`;}).join('')}
      </div>
    </div>`;
  },

  // =========== NEW REQUEST ===========
  renderNewRequest(){
    return `
    <div class="max-w-2xl mx-auto"><h1 class="font-display text-2xl font-bold text-gray-900 mb-1">New Request</h1><p class="text-sm text-gray-500 mb-6">Submit a printing or back office request to the queue</p>
    <form id="new-request-form" onsubmit="App.submitRequest(event)" class="space-y-5">
      <div><label class="form-label">Request Type</label><div class="flex gap-3"><label class="flex-1 cursor-pointer"><input type="radio" name="type" value="printing" checked class="hidden peer"><div class="border-2 border-gray-200 rounded-xl p-4 text-center peer-checked:border-copper-500 peer-checked:bg-copper-50 transition-all"><i class="fas fa-print text-xl text-gray-400 peer-checked:text-copper-500 mb-2 block"></i><div class="font-semibold text-sm">Printing / Mailing</div></div></label><label class="flex-1 cursor-pointer"><input type="radio" name="type" value="other" class="hidden peer"><div class="border-2 border-gray-200 rounded-xl p-4 text-center peer-checked:border-copper-500 peer-checked:bg-copper-50 transition-all"><i class="fas fa-folder-open text-xl text-gray-400 peer-checked:text-copper-500 mb-2 block"></i><div class="font-semibold text-sm">Other Request</div></div></label></div></div>
      <div class="grid grid-cols-2 gap-4"><div><label class="form-label">Your Name</label><input type="text" name="requester" class="form-input" value="${this.currentUser}" required></div><div><label class="form-label">Department</label><input type="text" name="requesterDept" class="form-input" placeholder="e.g., Compliance, HR"></div></div>
      <div class="grid grid-cols-2 gap-4"><div><label class="form-label">Facility</label><input type="text" name="facility" class="form-input" placeholder="e.g., Main Office, Branch North" required></div><div><label class="form-label">Priority</label><select name="priority" class="form-input form-select" required><option value="normal">Normal</option><option value="low">Low</option><option value="high">High</option><option value="urgent">Urgent</option></select></div></div>
      <div id="printing-fields"><div class="bg-amber-50/50 border border-amber-200/50 rounded-xl p-4 space-y-4"><div class="text-xs font-semibold text-amber-700 uppercase tracking-wider">Printing Details</div><div><label class="form-label">File Path</label><input type="text" name="filePath" class="form-input font-mono text-sm" placeholder="\\\\server\\share\\document.pdf" required></div><div><label class="form-label">Mailing Type</label><div class="grid grid-cols-3 gap-2"><label class="cursor-pointer"><input type="radio" name="mailingType" value="regular" checked class="hidden peer"><div class="border-2 border-gray-200 rounded-lg p-3 text-center peer-checked:border-copper-500 peer-checked:bg-copper-50 transition-all text-sm"><i class="fas fa-envelope text-gray-400 peer-checked:text-copper-500 block mb-1"></i>Regular Mail</div></label><label class="cursor-pointer"><input type="radio" name="mailingType" value="mailing-book" class="hidden peer"><div class="border-2 border-gray-200 rounded-lg p-3 text-center peer-checked:border-copper-500 peer-checked:bg-copper-50 transition-all text-sm"><i class="fas fa-book text-gray-400 peer-checked:text-copper-500 block mb-1"></i>Mailing Book</div></label><label class="cursor-pointer"><input type="radio" name="mailingType" value="tracking-number" class="hidden peer"><div class="border-2 border-gray-200 rounded-lg p-3 text-center peer-checked:border-copper-500 peer-checked:bg-copper-50 transition-all text-sm"><i class="fas fa-barcode text-gray-400 peer-checked:text-copper-500 block mb-1"></i>Tracking Number</div></label></div></div>
      <div id="tracking-fields" class="tracking-fields"><div class="border border-teal-200/60 rounded-lg p-4 bg-teal-50/30 space-y-4"><div class="text-xs font-semibold text-teal-700 uppercase tracking-wider"><i class="fas fa-shipping-fast mr-1"></i> Tracking &amp; Patient Info</div><div class="grid grid-cols-2 gap-4"><div><label class="form-label">Date of Service</label><input type="date" name="dateOfService" class="form-input"></div><div><label class="form-label">MRN or Patient ID</label><input type="text" name="mrnOrPatientId" class="form-input" placeholder="e.g., MRN-4820173"></div></div></div></div></div></div>
      <div id="other-fields" style="display:none"><div class="bg-blue-50/50 border border-blue-200/50 rounded-xl p-4 space-y-4"><div class="text-xs font-semibold text-blue-700 uppercase tracking-wider">Request Details</div><div><label class="form-label">Category</label><select name="category" class="form-input form-select"><option value="data-entry">Data Entry</option><option value="filing">Filing / Archiving</option><option value="supply-order">Supply Order</option><option value="equipment">Equipment / Maintenance</option><option value="document-prep">Document Preparation</option><option value="other">Other</option></select></div><div><label class="form-label">Description</label><textarea name="description" class="form-input" rows="4" placeholder="Describe what you need..."></textarea></div></div></div>
      <div><label class="form-label">Special Instructions</label><textarea name="specialInstructions" class="form-input" rows="2" placeholder="Any additional notes or instructions..."></textarea></div>
      <div class="flex gap-3 pt-2"><button type="submit" class="bg-copper-500 hover:bg-copper-600 text-white px-8 py-3 rounded-lg font-semibold text-sm transition-colors flex items-center gap-2"><i class="fas fa-paper-plane text-xs"></i> Submit Request</button><button type="button" onclick="App.navigate('queue')" class="bg-gray-100 hover:bg-gray-200 text-gray-700 px-6 py-3 rounded-lg font-semibold text-sm transition-colors">Cancel</button></div>
    </form></div>`;
  },

  // =========== NOTIFICATIONS PAGE ===========
  async renderNotificationsPage(){
    const notifs=await API.getNotifications();
    return `<div class="max-w-3xl mx-auto"><div class="flex items-center justify-between mb-5"><div><h1 class="font-display text-2xl font-bold text-gray-900">Notifications</h1><p class="text-sm text-gray-500 mt-1">All system activity and alerts</p></div><button onclick="App.markAllNotifsRead()" class="text-xs text-copper-500 hover:text-copper-700 font-semibold">Mark all as read</button></div><div class="space-y-2">${notifs.length===0?'<div class="text-center py-16 text-gray-400"><i class="fas fa-bell-slash text-3xl mb-3 block"></i><p class="text-sm">No notifications yet</p></div>':''}${notifs.map(n=>{const iconMap={new_ticket:'fa-plus-circle text-copper-500',endorsed:'fa-check-circle text-violet-500',status_change:'fa-exchange-alt text-cyan-500',assigned:'fa-user-plus text-blue-500'};const icon=iconMap[n.type]||'fa-bell text-gray-400';const pb=n.priority==='urgent'?'border-l-red-500':n.priority==='high'?'border-l-amber-400':'border-l-gray-200';return`<div class="bg-white rounded-xl border border-gray-200 border-l-4 ${pb} p-4 flex items-start gap-3 ${n.read?'opacity-60':''} cursor-pointer hover:bg-gray-50 transition-colors" onclick="App.markNotifRead('${n.id}');App.openTicket('${n.ticketId}')"><div class="w-8 h-8 rounded-full bg-gray-50 flex items-center justify-center flex-shrink-0"><i class="fas ${icon} text-sm"></i></div><div class="flex-1 min-w-0"><div class="text-sm text-gray-800">${n.message}</div><div class="text-[11px] text-gray-400 mt-1">${this.timeAgo(n.createdAt)}</div></div>${n.read?'':'<div class="w-2.5 h-2.5 rounded-full bg-copper-500 flex-shrink-0 mt-1.5"></div>'}</div>`;}).join('')}</div></div>`;
  },

  async renderAccounts(){
    const tab=this._accountsTab||'users';
    const users=this.users||[];

    if(tab==='audit'){
      let logs=[];
      try{logs=await API.getAuditLog();}catch(e){logs=[];}
      const actionLabel={user_created:'Created',user_updated:'Updated',user_activated:'Activated',user_deactivated:'Deactivated',password_reset:'Password Reset'};
      const actionColor={user_created:'bg-green-100 text-green-700',user_updated:'bg-blue-100 text-blue-700',user_activated:'bg-emerald-100 text-emerald-700',user_deactivated:'bg-gray-100 text-gray-600',password_reset:'bg-amber-100 text-amber-700'};
      return `
      <div class="max-w-6xl mx-auto">
        <div class="flex items-end justify-between mb-6"><div><h1 class="font-display text-2xl font-bold text-gray-900">Account Management</h1><p class="text-sm text-gray-500 mt-1">Manage user accounts, roles, and permissions.</p></div></div>
        <div class="flex gap-2 mb-5">
          <button class="filter-tab" onclick="App._accountsTab='users';App.render()"><i class="fas fa-users text-[10px] mr-1"></i>User Accounts</button>
          <button class="filter-tab active"><i class="fas fa-history text-[10px] mr-1"></i>Audit Log</button>
        </div>
        <div class="bg-white rounded-xl border border-gray-200 overflow-hidden">
          <div class="px-5 py-4 border-b border-gray-100 flex items-center justify-between"><h2 class="font-display font-bold text-base">Account Action History</h2><span class="text-xs text-gray-400">${logs.length} events</span></div>
          ${logs.length===0?'<div class="p-10 text-center text-gray-400 text-sm"><i class="fas fa-history text-2xl mb-3 block"></i>No audit events yet.</div>':''}
          <div class="divide-y divide-gray-100">${logs.map(l=>{const label=actionLabel[l.action]||l.action;const color=actionColor[l.action]||'bg-gray-100 text-gray-600';const initials=(l.targetUserName||'?').split(' ').map(w=>w[0]).join('').slice(0,2).toUpperCase();return`<div class="px-5 py-3 flex items-start gap-3"><div class="w-8 h-8 rounded-full bg-gray-100 flex items-center justify-center font-semibold text-xs text-gray-500 flex-shrink-0 mt-0.5">${initials}</div><div class="flex-1 min-w-0"><div class="flex items-center gap-2 flex-wrap"><span class="font-semibold text-sm text-gray-900">${l.targetUserName||'—'}</span><span class="text-[10px] uppercase font-semibold px-2 py-0.5 rounded-full ${color}">${label}</span></div><div class="text-xs text-gray-500 mt-0.5">${l.detail||''}</div><div class="text-[11px] text-gray-400 mt-1"><span class="font-medium text-gray-600">${l.performedByName||'System'}</span> &middot; ${this.formatTimestamp(l.timestamp)}</div></div></div>`;}).join('')}</div>
        </div>
      </div>`;
    }

    return `
    <div class="max-w-6xl mx-auto">
      <div class="flex items-end justify-between mb-6"><div><h1 class="font-display text-2xl font-bold text-gray-900">Account Management</h1><p class="text-sm text-gray-500 mt-1">Manage user accounts, roles, and permissions.</p></div></div>
      <div class="flex gap-2 mb-5">
        <button class="filter-tab active"><i class="fas fa-users text-[10px] mr-1"></i>User Accounts</button>
        <button class="filter-tab" onclick="App._accountsTab='audit';App.render()"><i class="fas fa-history text-[10px] mr-1"></i>Audit Log</button>
      </div>
      <div class="grid lg:grid-cols-3 gap-5">
        <div class="lg:col-span-2 bg-white rounded-xl border border-gray-200 overflow-hidden">
          <div class="px-5 py-4 border-b border-gray-100 flex items-center justify-between"><h2 class="font-display font-bold text-base">Existing Accounts</h2><span class="text-xs text-gray-400">${users.length} total</span></div>
          <div class="divide-y divide-gray-100">${users.length?users.map(u=>`<div class="px-5 py-4 flex items-start gap-3"><div class="w-9 h-9 rounded-full ${u.status==='active'?'bg-green-100 text-green-700':'bg-gray-100 text-gray-500'} flex items-center justify-center font-semibold text-xs">${u.fullName.split(' ').map(w=>w[0]).join('').slice(0,2)}</div><div class="flex-1 min-w-0"><div class="flex items-center gap-2"><div class="font-semibold text-sm text-gray-900">${u.fullName}</div><span class="text-[10px] uppercase font-semibold px-2 py-0.5 rounded-full ${u.status==='active'?'bg-green-100 text-green-700':'bg-gray-100 text-gray-500'}">${u.status}</span><span class="text-[10px] uppercase font-semibold px-2 py-0.5 rounded-full bg-blue-50 text-blue-700">${u.role}</span></div><div class="text-xs text-gray-500 mt-0.5">${u.email} ${u.department?`&middot; ${u.department}`:''}</div><div class="text-[11px] text-amber-600 mt-1">${u.mustChangePassword?'Temporary password pending reset at next login':'Password updated'}</div></div><div class="flex items-center gap-2"><button onclick="App.toggleUserStatus('${u.id}','${u.status}')" class="px-3 py-1.5 rounded-lg text-xs font-semibold ${u.status==='active'?'bg-gray-100 hover:bg-gray-200 text-gray-700':'bg-green-100 hover:bg-green-200 text-green-700'}">${u.status==='active'?'Deactivate':'Activate'}</button><button onclick="App.resetUserPassword('${u.id}')" class="px-3 py-1.5 rounded-lg text-xs font-semibold bg-amber-100 hover:bg-amber-200 text-amber-700">Reset Password</button></div></div>`).join(''):'<div class="p-8 text-center text-gray-400 text-sm">No accounts found.</div>'}</div>
        </div>
        <div class="bg-white rounded-xl border border-gray-200 p-5">
          <h2 class="font-display font-bold text-base mb-3">Create Account</h2>
          <form id="create-user-form" class="space-y-3">
            <div><label class="form-label">Full Name</label><input name="fullName" class="form-input" required></div>
            <div><label class="form-label">Email</label><input name="email" type="email" class="form-input" required></div>
            <div><label class="form-label">Role</label><select name="role" class="form-input form-select"><option value="operator">Operator</option><option value="manager">Manager</option><option value="requester">Requester</option></select></div>
            <div><label class="form-label">Department</label><input name="department" class="form-input" placeholder="Back Office"></div>
            <div><label class="form-label">Temporary Password</label><input name="password" class="form-input" minlength="8" required></div>
            <button type="submit" class="w-full bg-copper-500 hover:bg-copper-600 text-white py-2.5 rounded-lg text-sm font-semibold">Create Account</button>
          </form>
        </div>
      </div>
    </div>`;
  },

  async loadUsers(){
    this.users=await API.getUsers();
    this.updateUserDisplay();
  },

  // =========== TICKET DETAIL MODAL ===========
  async openTicket(id){
    const ticket=await API.getTicket(id);if(!ticket)return;
    const modal=document.getElementById('ticket-modal');const content=document.getElementById('ticket-modal-content');
    const statusFlow=['pending','assigned','endorsed','in-progress','completed'];const currentIdx=statusFlow.indexOf(ticket.status);
    const mailingLabel={regular:'Regular Mail','mailing-book':'With Mailing Book','tracking-number':'With Tracking Number'}[ticket.mailingType]||ticket.mailingType||'';
    const hasTrackingInfo=ticket.mailingType==='tracking-number'&&(ticket.dateOfService||ticket.mrnOrPatientId);

    content.innerHTML=`
    <div class="p-6">
      <div class="flex items-start justify-between mb-6"><div><div class="flex items-center gap-3 mb-1"><h2 class="font-display text-xl font-bold">${ticket.id}</h2><span class="badge badge-${ticket.status}">${ticket.status.replace('-',' ')}</span><span class="priority-dot priority-${ticket.priority}"></span></div><div class="text-sm text-gray-500">${ticket.type==='printing'?'Printing / Mailing Request':'Back Office Request'} &middot; Created ${this.timeAgo(ticket.createdAt)} by ${ticket.requester}</div></div><button onclick="App.closeTicketModal()" class="w-8 h-8 rounded-lg flex items-center justify-center hover:bg-gray-100 text-gray-400" aria-label="Close"><i class="fas fa-times"></i></button></div>
      <div class="flex items-center gap-1 mb-6 p-3 bg-gray-50 rounded-xl">${statusFlow.map((s,i)=>{const isActive=i<=currentIdx&&ticket.status!=='cancelled';const isCurrent=s===ticket.status;const colors={pending:'bg-amber-400',assigned:'bg-blue-400',endorsed:'bg-violet-400','in-progress':'bg-cyan-400',completed:'bg-green-400'};return`<div class="flex-1 text-center"><div class="h-2 rounded-full ${isActive?colors[s]:'bg-gray-200'} mb-1.5 ${isCurrent?'ring-2 ring-offset-1 ring-copper-400':''}"></div><div class="text-[10px] font-medium ${isCurrent?'text-copper-600':isActive?'text-gray-600':'text-gray-400'}">${s.replace('-',' ')}</div></div>`;}).join('')}</div>
      <div class="grid grid-cols-2 gap-3 mb-6"><div class="bg-gray-50 rounded-lg p-3"><div class="text-[10px] uppercase tracking-wider text-gray-400 font-semibold mb-1">Requester</div><div class="text-sm font-medium">${ticket.requester} <span class="text-gray-400 font-normal">${ticket.requesterDept?'('+ticket.requesterDept+')':''}</span></div></div><div class="bg-gray-50 rounded-lg p-3"><div class="text-[10px] uppercase tracking-wider text-gray-400 font-semibold mb-1">Facility</div><div class="text-sm font-medium">${ticket.facility}</div></div><div class="bg-gray-50 rounded-lg p-3"><div class="text-[10px] uppercase tracking-wider text-gray-400 font-semibold mb-1">Assigned To</div><div class="text-sm font-medium">${ticket.assignedTo||'<span class="text-gray-400 italic">Unassigned</span>'}</div></div><div class="bg-gray-50 rounded-lg p-3"><div class="text-[10px] uppercase tracking-wider text-gray-400 font-semibold mb-1">Endorsed By</div><div class="text-sm font-medium">${ticket.endorsedBy||'<span class="text-gray-400 italic">Not yet endorsed</span>'}</div></div></div>
      ${ticket.type==='printing'?`<div class="border border-amber-200 rounded-xl p-4 mb-6 bg-amber-50/30"><div class="text-xs font-semibold text-amber-700 uppercase tracking-wider mb-3"><i class="fas fa-print mr-1"></i> Printing Details</div><div class="grid grid-cols-2 gap-3"><div><div class="text-[10px] uppercase tracking-wider text-gray-400 font-semibold">File Path</div><div class="text-sm font-mono mt-0.5 break-all text-gray-800 flex items-start gap-2"><span class="flex-1">${ticket.filePath||'—'}</span>${ticket.filePath?`<button title="Copy file path" onclick="App.copyText('${this.escapeJsString(ticket.filePath)}','File path copied')" class="text-gray-400 hover:text-copper-600 transition-colors mt-0.5" aria-label="Copy file path"><i class="fas fa-copy text-xs"></i></button>`:''}</div></div><div><div class="text-[10px] uppercase tracking-wider text-gray-400 font-semibold">Mailing Type</div><div class="text-sm font-medium mt-0.5">${mailingLabel}</div></div></div>${hasTrackingInfo?`<div class="mt-4 pt-4 border-t border-amber-200"><div class="text-xs font-semibold text-teal-700 uppercase tracking-wider mb-3"><i class="fas fa-shipping-fast mr-1"></i> Tracking &amp; Patient Info</div><div class="grid grid-cols-2 gap-3"><div><div class="text-[10px] uppercase tracking-wider text-gray-400 font-semibold">Date of Service</div><div class="text-sm mt-0.5">${ticket.dateOfService?new Date(ticket.dateOfService+'T00:00:00').toLocaleDateString(undefined,{year:'numeric',month:'long',day:'numeric'}):'—'}</div></div><div><div class="text-[10px] uppercase tracking-wider text-gray-400 font-semibold">MRN / Patient ID</div><div class="text-sm font-mono mt-0.5 font-semibold text-teal-800">${ticket.mrnOrPatientId||'—'}</div></div></div></div>`:''}${ticket.trackingNumber?`<div class="mt-4 pt-4 border-t border-amber-200"><div class="text-[10px] uppercase tracking-wider text-gray-400 font-semibold">Tracking Number</div><div class="text-sm font-mono font-bold text-green-700 mt-0.5">${ticket.trackingNumber}</div></div>`:''}</div>`:`<div class="border border-blue-200 rounded-xl p-4 mb-6 bg-blue-50/30"><div class="text-xs font-semibold text-blue-700 uppercase tracking-wider mb-3"><i class="fas fa-folder-open mr-1"></i> Request Details</div><div class="mb-2"><div class="text-[10px] uppercase tracking-wider text-gray-400 font-semibold">Category</div><div class="text-sm font-medium mt-0.5">${(ticket.category||'other').replace('-',' ').replace(/\b\w/g,c=>c.toUpperCase())}</div></div><div><div class="text-[10px] uppercase tracking-wider text-gray-400 font-semibold">Description</div><div class="text-sm mt-0.5 text-gray-700">${ticket.description||'—'}</div></div></div>`}
      ${ticket.specialInstructions?`<div class="bg-gray-50 rounded-lg p-3 mb-6"><div class="text-[10px] uppercase tracking-wider text-gray-400 font-semibold mb-1">Special Instructions</div><div class="text-sm text-gray-700">${ticket.specialInstructions}</div></div>`:''}
      ${['pending','assigned','endorsed','in-progress','cancelled'].includes(ticket.status)?`<div class="flex flex-wrap gap-2 mb-6 p-4 bg-gray-50 rounded-xl">${['pending','assigned'].includes(ticket.status)&&this.canDo('endorse')?`<button onclick="App.endorseTicket('${ticket.id}')" class="bg-violet-500 hover:bg-violet-600 text-white px-4 py-2 rounded-lg text-sm font-semibold transition-colors flex items-center gap-2"><i class="fas fa-check-circle text-xs"></i> Endorse</button>`:''} ${['pending','assigned','endorsed','in-progress'].includes(ticket.status)&&this.canDo('assign')?`<select id="assign-select-${ticket.id}" class="form-input form-select py-2 text-sm w-44">${this.assignableUserOptions(ticket.assignedTo)}</select><button onclick="App.assignTicket('${ticket.id}')" class="bg-blue-500 hover:bg-blue-600 text-white px-4 py-2 rounded-lg text-sm font-semibold transition-colors flex items-center gap-2"><i class="fas fa-user-plus text-xs"></i> ${ticket.assignedTo?'Reassign':'Assign'}</button>`:''} ${ticket.status==='endorsed'&&this.canDo('changeStatus')?`<button onclick="App.changeStatus('${ticket.id}','in-progress')" class="bg-cyan-500 hover:bg-cyan-600 text-white px-4 py-2 rounded-lg text-sm font-semibold transition-colors flex items-center gap-2"><i class="fas fa-play text-xs"></i> Start Progress</button>`:''} ${ticket.status==='in-progress'&&this.canDo('changeStatus')?`<button onclick="App.completeTicket('${ticket.id}')" class="bg-green-500 hover:bg-green-600 text-white px-4 py-2 rounded-lg text-sm font-semibold transition-colors flex items-center gap-2"><i class="fas fa-check text-xs"></i> Mark Completed</button>`:''} ${ticket.status==='cancelled'&&this.canDo('changeStatus')?`<button onclick="App.changeStatus('${ticket.id}','pending')" class="bg-emerald-500 hover:bg-emerald-600 text-white px-4 py-2 rounded-lg text-sm font-semibold transition-colors ml-auto flex items-center gap-2"><i class="fas fa-rotate-left text-xs"></i> Re-enable</button>`:''} ${['pending','assigned','endorsed','in-progress'].includes(ticket.status)&&this.canDo('changeStatus')?`<button onclick="App.changeStatus('${ticket.id}','cancelled')" class="bg-gray-200 hover:bg-red-100 hover:text-red-600 text-gray-600 px-4 py-2 rounded-lg text-sm font-semibold transition-colors ml-auto"><i class="fas fa-ban text-xs mr-1"></i> Cancel</button>`:''}</div>`:''}
      <div class="mb-6"><div class="text-xs font-semibold text-gray-600 uppercase tracking-wider mb-2">Add Note</div><div class="flex gap-2"><input type="text" id="note-input-${ticket.id}" class="form-input text-sm flex-1" placeholder="Type a note..." onkeydown="if(event.key==='Enter')App.addNote('${ticket.id}')"><button onclick="App.addNote('${ticket.id}')" class="bg-copper-500 hover:bg-copper-600 text-white px-4 py-2 rounded-lg text-sm font-semibold transition-colors">Send</button></div></div>
      <div><div class="text-xs font-semibold text-gray-600 uppercase tracking-wider mb-3">Activity Timeline</div><div class="pl-1">${ticket.activityLog.slice().reverse().map(a=>{const dc={created:'#c2703e',endorsed:'#8b5cf6','status:in-progress':'#0891b2','status:completed':'#16a34a','status:cancelled':'#ef4444',note:'#9ca3af',assigned:'#3b82f6'};return`<div class="timeline-item"><div class="timeline-dot" style="border-color:${dc[a.action]||'#d1d5db'}"></div><div class="text-sm"><span class="font-semibold">${a.by}</span> <span class="text-gray-600">${a.detail}</span></div><div class="text-[11px] text-gray-400">${this.formatTimestamp(a.timestamp)}</div></div>`;}).join('')}</div></div>
    </div>`;
    modal.classList.add('open');
  },

  closeTicketModal(){document.getElementById('ticket-modal').classList.remove('open')},

  // =========== ACTIONS ===========
  async submitRequest(e){
    e.preventDefault();const form=e.target;const data=new FormData(form);const type=data.get('type');
    const payload={type,requester:data.get('requester'),requesterDept:data.get('requesterDept'),facility:data.get('facility'),priority:data.get('priority'),specialInstructions:data.get('specialInstructions'),dateOfService:'',mrnOrPatientId:''};
    if(type==='printing'){payload.filePath=data.get('filePath');payload.mailingType=data.get('mailingType');if(payload.mailingType==='tracking-number'){payload.dateOfService=data.get('dateOfService');payload.mrnOrPatientId=data.get('mrnOrPatientId')}}else{payload.category=data.get('category');payload.description=data.get('description')}
    if(!payload.facility){this.toast('Please enter a facility','error');return}if(type==='printing'&&!payload.filePath){this.toast('Please provide the file path','error');return}if(type==='other'&&!payload.description){this.toast('Please provide a description','error');return}
    try{const ticket=await API.createTicket(payload);this.toast(`Request ${ticket.id} submitted successfully`,'success');this.navigate('queue')}catch(err){this.toast('Failed to submit: '+err.message,'error')}
  },

  async endorseTicket(id){try{const t=await API.endorseTicket(id);this.toast(`${id} endorsed and assigned to ${t.assignedTo}`,'success');this.openTicket(id);this.updateNotifBadge()}catch(e){this.toast(e.message,'error')}},
  async assignTicket(id){const sel=document.getElementById(`assign-select-${id}`);const v=sel?.value;if(!v){this.toast('Select a person to assign','warning');return}try{await API.assignTicket(id,v);this.toast(`${id} assigned to ${v}`,'success');this.openTicket(id)}catch(e){this.toast(e.message,'error')}},
  async changeStatus(id,status){try{await API.updateStatus(id,status);this.toast(`${id} → ${status.replace('-',' ')}`,'info');this.openTicket(id);this.updateNotifBadge()}catch(e){this.toast(e.message,'error')}},
  async completeTicket(id){const t=await API.getTicket(id);if(t.type==='printing'&&t.mailingType==='tracking-number'&&!t.trackingNumber){const tr=prompt('Enter tracking number:');if(!tr){this.toast('Tracking number required','warning');return}await API.updateTracking(id,tr);}await this.changeStatus(id,'completed')},
  async addNote(id){const input=document.getElementById(`note-input-${id}`);const note=input?.value?.trim();if(!note)return;try{await API.addNote(id,note);input.value='';this.toast('Note added','info');this.openTicket(id)}catch(e){this.toast(e.message,'error')}},
  assignableUserOptions(selected){
    const options=(this.users||[])
      .filter(u=>u.status==='active' && (u.fullName||'').trim().toLowerCase()!=='neutral')
      .map(u=>`<option ${selected===u.fullName?'selected':''}>${u.fullName}</option>`)
      .join('');
    return `<option value="">Assign to...</option>${options}`;
  },

  async toggleNotifPanel(){const panel=document.getElementById('notif-panel');if(panel.classList.contains('open')){panel.classList.remove('open');return}const notifs=await API.getNotifications();const list=document.getElementById('notif-list');if(!notifs.length){list.innerHTML='<div class="p-8 text-center text-gray-400 text-sm"><i class="fas fa-bell-slash text-2xl mb-2 block"></i>No notifications</div>'}else{list.innerHTML=notifs.slice(0,20).map(n=>{const im={new_ticket:'fa-plus-circle text-copper-500',endorsed:'fa-check-circle text-violet-500',status_change:'fa-exchange-alt text-cyan-500',assigned:'fa-user-plus text-blue-500'};const icon=im[n.type]||'fa-bell text-gray-400';return`<div class="flex items-start gap-3 p-4 border-b border-gray-100 hover:bg-gray-50 cursor-pointer transition-colors ${n.read?'opacity-50':''}" onclick="App.markNotifRead('${n.id}');App.closeNotifPanel();App.openTicket('${n.ticketId}')"><div class="w-8 h-8 rounded-full bg-gray-50 flex items-center justify-center flex-shrink-0"><i class="fas ${icon} text-sm"></i></div><div class="flex-1 min-w-0"><div class="text-sm text-gray-800">${n.message}</div><div class="text-[11px] text-gray-400 mt-0.5">${this.timeAgo(n.createdAt)}</div></div>${n.read?'':'<div class="w-2.5 h-2.5 rounded-full bg-copper-500 flex-shrink-0 mt-1.5"></div>'}</div>`;}).join('')}panel.classList.add('open')},
  closeNotifPanel(){document.getElementById('notif-panel').classList.remove('open')},

  async updateNotifBadge(){try{const data=await API.getUnreadCount();const count=data.count;const badge=document.getElementById('notif-badge'),navBadge=document.getElementById('nav-notif-badge');if(count>0){badge.style.display='flex';badge.textContent=count>9?'9+':count;navBadge.style.display='flex';navBadge.textContent=count>9?'9+':count;const bell=document.getElementById('notif-bell');bell.querySelector('i').classList.add('bell-pulse');setTimeout(()=>bell.querySelector('i').classList.remove('bell-pulse'),800);}else{badge.style.display='none';navBadge.style.display='none'}}catch(e){console.error(e)}},
  async markAllNotifsRead(){await API.markAllNotifsRead();await this.updateNotifBadge();this.render()},
  async markNotifRead(id){await API.markNotifRead(id);await this.updateNotifBadge()},
  async createAccount(e){
    e.preventDefault();
    const form=e.target;
    const data=new FormData(form);
    const payload={
      fullName:(data.get('fullName')||'').trim(),
      email:(data.get('email')||'').trim(),
      role:(data.get('role')||'operator').trim(),
      department:(data.get('department')||'').trim(),
      password:(data.get('password')||'').trim(),
    };
    if(payload.password.length<8){this.toast('Password must be at least 8 characters','warning');return}
    try{await API.createUser(payload);this.toast('Account created','success');form.reset();await this.loadUsers();this.render()}catch(err){this.toast('Failed to create account: '+err.message,'error')}
  },
  async toggleUserStatus(id,currentStatus){
    try{await API.updateUser(id,{status:currentStatus==='active'?'inactive':'active'});await this.loadUsers();this.render();this.toast('Account status updated','info')}catch(err){this.toast('Failed to update account: '+err.message,'error')}
  },
  async resetUserPassword(id){
    const temp=prompt('Enter a new temporary password (min 8 chars):');
    if(!temp)return;
    if(temp.trim().length<8){this.toast('Password must be at least 8 characters','warning');return}
    try{await API.resetUserPassword(id,temp.trim());await this.loadUsers();this.render();this.toast('Temporary password updated','success')}catch(err){this.toast('Reset failed: '+err.message,'error')}
  },

  startPolling(){this.pollInterval=setInterval(async()=>{await this.updateNotifBadge();if(this.currentView==='dashboard'||this.currentView==='queue')this.render()},5000)},
  toggleSidebar(){document.getElementById('sidebar').classList.toggle('collapsed')},
  
  handleSearch(query){this.filters.search=query;if(this.currentView!=='queue')this.navigate('queue');else this.render()},
  escapeJsString(value){return String(value||'').replace(/\\/g,'\\\\').replace(/'/g,"\\'")},
  async copyText(value,successMessage='Copied to clipboard'){
    if(!value){this.toast('Nothing to copy','warning');return}
    try{
      await navigator.clipboard.writeText(value);
      this.toast(successMessage,'success');
    }catch(e){
      this.toast('Copy failed','error');
    }
  },
  toast(message,type='info'){const container=document.getElementById('toast-container');const toast=document.createElement('div');const im={success:'fa-check-circle',error:'fa-exclamation-circle',warning:'fa-exclamation-triangle',info:'fa-info-circle'};toast.className=`toast toast-${type}`;toast.innerHTML=`<i class="fas ${im[type]}"></i><span>${message}</span>`;container.appendChild(toast);requestAnimationFrame(()=>toast.classList.add('show'));setTimeout(()=>{toast.classList.remove('show');setTimeout(()=>toast.remove(),300)},3500)},
  timeAgo(ts){const diff=Date.now()-ts;const mins=Math.floor(diff/60000);if(mins<1)return'Just now';if(mins<60)return`${mins}m ago`;const hrs=Math.floor(mins/60);if(hrs<24)return`${hrs}h ago`;const days=Math.floor(hrs/24);if(days===1)return'Yesterday';if(days<7)return`${days}d ago`;return new Date(ts).toLocaleDateString()},
  formatTimestamp(ts){const d=new Date(ts);return d.toLocaleDateString(undefined,{month:'short',day:'numeric'})+' at '+d.toLocaleTimeString(undefined,{hour:'2-digit',minute:'2-digit'})},

  bindEvents(){
    const form=document.getElementById('new-request-form');
    if(form){
      form.querySelectorAll('input[name="type"]').forEach(r=>{r.addEventListener('change',()=>{document.getElementById('printing-fields').style.display=r.value==='printing'&&r.checked?'block':'none';document.getElementById('other-fields').style.display=r.value==='other'&&r.checked?'block':'none';const fp=form.querySelector('[name="filePath"]');if(fp)fp.required=r.value==='printing';const desc=form.querySelector('[name="description"]');if(desc)desc.required=r.value==='other'})});
      const tf=document.getElementById('tracking-fields');if(tf){const cm=form.querySelector('input[name="mailingType"]:checked');tf.classList.toggle('visible',cm&&cm.value==='tracking-number');form.querySelectorAll('input[name="mailingType"]').forEach(r=>{r.addEventListener('change',()=>{tf.classList.toggle('visible',r.value==='tracking-number'&&r.checked)})})}
    }
    const createUserForm=document.getElementById('create-user-form');
    if(createUserForm){createUserForm.addEventListener('submit',(e)=>this.createAccount(e));}
    const changePwForm=document.getElementById('change-password-form');
    if(changePwForm){changePwForm.addEventListener('submit',(e)=>this.submitChangePassword(e));}
  }
};

document.addEventListener('DOMContentLoaded',()=>App.init());
</script>
</body>
</html>
"""

@app.route('/')
def index():
  return Response(HTML_TEMPLATE, mimetype='text/html')

# Ensure DB/tables are present even when starting with `flask run`.
init_db()

if __name__ == '__main__':
    # Host 0.0.0.0 exposes the server to your local network
    app.run(host='0.0.0.0', port=5000, debug=True)