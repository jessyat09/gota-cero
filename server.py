#!/usr/bin/env python3
# Servidor web Gota-Cero con PostgreSQL externo (Neon/Supabase) y respaldo SQLite local.
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from email.parser import BytesParser
from email.policy import default
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
from http.cookies import SimpleCookie
import hashlib, hmac, json, mimetypes, os, re, secrets, sqlite3, time

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:
    psycopg = None
    dict_row = None

ROOT = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get('DATA_DIR', str(ROOT / 'data')))
DB_PATH = DATA_DIR / 'gota_cero.db'
DATABASE_URL = os.environ.get('DATABASE_URL', '').strip()
USE_POSTGRES = bool(DATABASE_URL)
HOST = os.environ.get('HOST', '0.0.0.0')
PORT = int(os.environ.get('PORT', '8000'))
ROUNDS = 310_000
ROLE_NAMES = {'student': 'Estudiante', 'admin': 'Administrador', 'director': 'Director'}
MANAGER_ROLES = {'admin', 'director'}
MAX_UPLOAD = 5 * 1024 * 1024
PUBLIC_FILES = {'/', '/index.html', '/app.js', '/styles.css', '/login.css', '/favicon.ico'}


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def _normalize_pg_url(url: str) -> str:
    if url.startswith('postgres://'):
        url = 'postgresql://' + url[len('postgres://'):]
    parts = urlsplit(url)
    query = dict(parse_qsl(parts.query))
    host = parts.hostname or ''
    if host not in ('localhost', '127.0.0.1', '::1') and 'sslmode' not in query:
        query['sslmode'] = 'require'
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


class DBAdapter:
    def __init__(self, conn, is_pg: bool):
        self.conn = conn
        self.is_pg = is_pg

    def _sql(self, sql: str) -> str:
        if not self.is_pg:
            return sql
        return sql.replace('?', '%s')

    def execute(self, sql: str, params=()):
        cur = self.conn.cursor()
        cur.execute(self._sql(sql), params)
        return cur

    def fetchone(self, sql: str, params=()):
        cur = self.execute(sql, params)
        row = cur.fetchone()
        return dict(row) if row is not None else None

    def fetchall(self, sql: str, params=()):
        cur = self.execute(sql, params)
        return [dict(r) for r in cur.fetchall()]

    def insert_returning_id(self, sql: str, params=()) -> int:
        if self.is_pg:
            row = self.fetchone(sql + ' RETURNING id', params)
            return int(row['id'])
        cur = self.execute(sql, params)
        return int(cur.lastrowid)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is None:
            self.conn.commit()
        else:
            self.conn.rollback()
        self.conn.close()


def connect() -> DBAdapter:
    if USE_POSTGRES:
        if psycopg is None:
            raise RuntimeError('Falta instalar psycopg[binary]. Ejecuta: pip install -r requirements.txt')
        conn = psycopg.connect(_normalize_pg_url(DATABASE_URL), row_factory=dict_row)
        return DBAdapter(conn, True)
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys = ON')
    conn.execute('PRAGMA journal_mode = WAL')
    return DBAdapter(conn, False)


def password_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    value = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, ROUNDS)
    return salt.hex() + '$' + value.hex()


def verify_password(password, saved):
    try:
        salt_hex, _ = saved.split('$', 1)
        return hmac.compare_digest(password_hash(password, bytes.fromhex(salt_hex)), saved)
    except (ValueError, TypeError):
        return False


def init_db():
    with connect() as db:
        if db.is_pg:
            db.execute('''
            CREATE TABLE IF NOT EXISTS users (
              id SERIAL PRIMARY KEY,
              username VARCHAR(80) NOT NULL UNIQUE,
              display_name VARCHAR(160) NOT NULL,
              role VARCHAR(20) NOT NULL CHECK(role IN ('student','admin','director')),
              password_hash TEXT NOT NULL,
              active INTEGER NOT NULL DEFAULT 1,
              created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
            )''')
            db.execute('''
            CREATE TABLE IF NOT EXISTS sessions (
              token_hash VARCHAR(64) PRIMARY KEY,
              user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
              expires_at BIGINT NOT NULL,
              created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
            )''')
            db.execute('''
            CREATE TABLE IF NOT EXISTS access_log (
              id BIGSERIAL PRIMARY KEY,
              user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
              username VARCHAR(80) NOT NULL,
              action VARCHAR(160) NOT NULL,
              created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
            )''')
            db.execute('''
            CREATE TABLE IF NOT EXISTS leaks (
              id SERIAL PRIMARY KEY,
              report_code VARCHAR(24) NOT NULL UNIQUE,
              location VARCHAR(160) NOT NULL,
              leak_type VARCHAR(80) NOT NULL,
              description TEXT NOT NULL,
              priority VARCHAR(20) NOT NULL CHECK(priority IN ('Alta','Media','Baja')),
              status VARCHAR(20) NOT NULL DEFAULT 'Pendiente' CHECK(status IN ('Pendiente','En atención','Atendida')),
              evidence_name VARCHAR(180),
              evidence_mime VARCHAR(64),
              evidence_data BYTEA,
              reporter_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
              created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
              updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
            )''')
            db.execute('ALTER TABLE leaks ADD COLUMN IF NOT EXISTS evidence_mime VARCHAR(64)')
            db.execute('ALTER TABLE leaks ADD COLUMN IF NOT EXISTS evidence_data BYTEA')
        else:
            db.conn.executescript('''
            CREATE TABLE IF NOT EXISTS users (
              id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE,
              display_name TEXT NOT NULL,
              role TEXT NOT NULL CHECK(role IN ('student','admin','director')),
              password_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
              created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS sessions (
              token_hash TEXT PRIMARY KEY,
              user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
              expires_at INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS access_log (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
              username TEXT NOT NULL, action TEXT NOT NULL,
              created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS leaks (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              report_code TEXT NOT NULL UNIQUE, location TEXT NOT NULL,
              leak_type TEXT NOT NULL, description TEXT NOT NULL,
              priority TEXT NOT NULL CHECK(priority IN ('Alta','Media','Baja')),
              status TEXT NOT NULL DEFAULT 'Pendiente' CHECK(status IN ('Pendiente','En atención','Atendida')),
              evidence_name TEXT, evidence_mime TEXT, evidence_data BLOB,
              reporter_id INTEGER REFERENCES users(id),
              created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
              updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            ''')

        demos = [
            ('estudiante', 'Estudiante de prueba', 'student', 'agua123'),
            ('admin', 'Administración escolar', 'admin', '166ad'),
            ('director', 'Dirección escolar', 'director', 'cbtis166dic'),
        ]
        for username, display, role, password in demos:
            exists = db.fetchone('SELECT id FROM users WHERE username=?', (username,))
            if not exists:
                db.execute(
                    'INSERT INTO users(username,display_name,role,password_hash,active) VALUES(?,?,?,?,1)',
                    (username, display, role, password_hash(password))
                )


def json_body(handler, limit=16384):
    try:
        size = int(handler.headers.get('Content-Length', '0'))
        if size > limit:
            return None
        return json.loads(handler.rfile.read(size) or b'{}')
    except (ValueError, json.JSONDecodeError):
        return None


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def log_message(self, fmt, *args):
        print('[%s] %s' % (self.log_date_time_string(), fmt % args), flush=True)

    def _is_https(self):
        return self.headers.get('X-Forwarded-Proto', '').lower() == 'https'

    def _clean_path(self):
        return urlsplit(self.path).path

    def send_json(self, status, data, cookie=None, clear=False):
        raw = json.dumps(data, ensure_ascii=False).encode()
        secure_flag = '; Secure' if self._is_https() else ''
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(raw)))
        if cookie:
            self.send_header(
                'Set-Cookie',
                f'GC_SESSION={cookie}; HttpOnly; SameSite=Lax; Path=/; Max-Age=28800{secure_flag}'
            )
        if clear:
            self.send_header(
                'Set-Cookie',
                f'GC_SESSION=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{secure_flag}'
            )
        self.end_headers()
        self.wfile.write(raw)

    def session_user(self):
        cookie = SimpleCookie(self.headers.get('Cookie', ''))
        morsel = cookie.get('GC_SESSION')
        if not morsel:
            return None
        token_hash = hashlib.sha256(morsel.value.encode()).hexdigest()
        with connect() as db:
            row = db.fetchone(
                '''SELECT u.id,u.username,u.display_name,u.role FROM sessions s
                   JOIN users u ON u.id=s.user_id WHERE s.token_hash=?
                   AND s.expires_at>? AND u.active=1''',
                (token_hash, int(time.time()))
            )
            if row:
                return row
            db.execute('DELETE FROM sessions WHERE token_hash=?', (token_hash,))
        return None

    def multipart_fields(self):
        size = int(self.headers.get('Content-Length', '0'))
        if size <= 0 or size > MAX_UPLOAD + 32768:
            raise ValueError('La evidencia supera el máximo permitido de 5 MB.')
        raw = self.rfile.read(size)
        content_type = self.headers.get('Content-Type', '')
        msg = BytesParser(policy=default).parsebytes(
            ('Content-Type: ' + content_type + '\r\nMIME-Version: 1.0\r\n\r\n').encode() + raw)
        if not msg.is_multipart():
            raise ValueError('Formulario de reporte inválido.')
        fields, upload = {}, None
        for part in msg.iter_parts():
            name = part.get_param('name', header='content-disposition')
            if not name:
                continue
            payload = part.get_payload(decode=True) or b''
            filename = part.get_filename()
            if filename:
                if len(payload) > MAX_UPLOAD:
                    raise ValueError('La evidencia supera el máximo permitido de 5 MB.')
                mime = part.get_content_type().lower()
                if mime not in ('image/jpeg', 'image/png', 'image/gif', 'image/webp', 'image/bmp'):
                    raise ValueError('Adjunta una imagen PNG, JPG, GIF, WEBP o BMP.')
                upload = (filename[:180], mime, payload)
            else:
                fields[name] = payload.decode(part.get_content_charset() or 'utf-8', errors='replace').strip()
        return fields, upload

    def do_HEAD(self):
        path = self._clean_path()
        if path == '/healthz':
            self.send_response(200)
            self.send_header('Content-Type', 'application/json; charset=utf-8')
            self.end_headers()
            return
        if path not in PUBLIC_FILES:
            self.send_error(404)
            return
        return super().do_HEAD()

    def do_GET(self):
        path = self._clean_path()
        if path == '/healthz':
            return self.send_json(200, {'ok': True, 'db': 'postgresql' if USE_POSTGRES else 'sqlite'})
        if path == '/api/me':
            user = self.session_user()
            if not user:
                return self.send_json(401, {'ok': False, 'error': 'Inicia sesión.'})
            return self.send_json(200, {'ok': True, 'user': user, 'role_name': ROLE_NAMES[user['role']]})
        if path == '/api/leaks':
            user = self.session_user()
            if not user:
                return self.send_json(401, {'ok': False, 'error': 'Inicia sesión.'})
            with connect() as db:
                rows = db.fetchall(
                    '''SELECT l.id,l.report_code,l.location,l.leak_type,l.description,
                       l.priority,l.status,l.evidence_name,l.reporter_id,l.created_at,u.display_name AS reporter
                       FROM leaks l LEFT JOIN users u ON u.id=l.reporter_id ORDER BY l.id DESC'''
                )
            data = []
            for item in rows:
                if item.get('created_at') is not None:
                    item['created_at'] = str(item['created_at'])
                item['evidence_url'] = f"/api/evidence/{item['id']}" if item['evidence_name'] else None
                item['evidence_visible'] = user['role'] != 'student' or item['reporter_id'] == user['id']
                item.pop('reporter_id', None)
                data.append(item)
            return self.send_json(200, {'ok': True, 'leaks': data})
        if path.startswith('/api/evidence/'):
            user = self.session_user()
            if not user:
                return self.send_json(401, {'ok': False, 'error': 'Inicia sesión.'})
            match = re.fullmatch(r'/api/evidence/(\d+)', path)
            if not match:
                return self.send_json(404, {'ok': False, 'error': 'Evidencia no encontrada.'})
            with connect() as db:
                row = db.fetchone(
                    'SELECT evidence_name,evidence_mime,evidence_data,reporter_id FROM leaks WHERE id=?',
                    (int(match.group(1)),)
                )
            if row and user['role'] == 'student' and row['reporter_id'] != user['id']:
                return self.send_json(403, {'ok': False, 'error': 'Solo puedes consultar la evidencia de tus reportes.'})
            if not row or not row['evidence_data']:
                return self.send_json(404, {'ok': False, 'error': 'Evidencia no encontrada.'})
            raw = bytes(row['evidence_data'])
            mime = row['evidence_mime'] or mimetypes.guess_type(row['evidence_name'] or '')[0] or 'application/octet-stream'
            self.send_response(200)
            self.send_header('Content-Type', mime)
            self.send_header('Content-Length', str(len(raw)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.end_headers()
            self.wfile.write(raw)
            return
        if path.startswith('/api/'):
            return self.send_json(404, {'ok': False, 'error': 'Ruta no encontrada.'})
        if path not in PUBLIC_FILES:
            self.send_error(404)
            return
        return super().do_GET()

    def do_POST(self):
        path = self._clean_path()
        if path == '/api/login':
            body = json_body(self, 4096)
            if not isinstance(body, dict):
                return self.send_json(400, {'ok': False, 'error': 'Solicitud inválida.'})
            username = str(body.get('username', '')).strip().lower()[:80]
            password = str(body.get('password', ''))[:256]
            with connect() as db:
                user = db.fetchone('SELECT * FROM users WHERE username=? AND active=1', (username,))
                if not user or not verify_password(password, user['password_hash']):
                    db.execute('INSERT INTO access_log(username,action) VALUES(?,?)', (username or '(vacío)', 'login_failed'))
                    return self.send_json(401, {'ok': False, 'error': 'Usuario o contraseña incorrectos.'})
                token = secrets.token_urlsafe(32)
                token_hash = hashlib.sha256(token.encode()).hexdigest()
                db.execute(
                    'INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)',
                    (token_hash, user['id'], int(time.time()) + 8 * 60 * 60)
                )
                db.execute('INSERT INTO access_log(user_id,username,action) VALUES(?,?,?)', (user['id'], username, 'login'))
                result = {
                    'id': user['id'],
                    'username': user['username'],
                    'display_name': user['display_name'],
                    'role': user['role']
                }
            return self.send_json(200, {'ok': True, 'user': result, 'role_name': ROLE_NAMES[result['role']]}, cookie=token)
        if path == '/api/logout':
            cookie = SimpleCookie(self.headers.get('Cookie', ''))
            morsel = cookie.get('GC_SESSION')
            if morsel:
                token_hash = hashlib.sha256(morsel.value.encode()).hexdigest()
                with connect() as db:
                    user = db.fetchone(
                        'SELECT u.id,u.username FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?',
                        (token_hash,)
                    )
                    if user:
                        db.execute('INSERT INTO access_log(user_id,username,action) VALUES(?,?,?)', (user['id'], user['username'], 'logout'))
                    db.execute('DELETE FROM sessions WHERE token_hash=?', (token_hash,))
            return self.send_json(200, {'ok': True}, clear=True)
        if path == '/api/leaks':
            user = self.session_user()
            if not user:
                return self.send_json(401, {'ok': False, 'error': 'Inicia sesión.'})
            try:
                fields, upload = self.multipart_fields()
            except ValueError as exc:
                return self.send_json(400, {'ok': False, 'error': str(exc)})
            required = ('location', 'type', 'description', 'priority')
            if any(not fields.get(key) for key in required):
                return self.send_json(400, {'ok': False, 'error': 'Completa ubicación, tipo, descripción y prioridad.'})
            if fields['priority'] not in ('Alta', 'Media', 'Baja'):
                return self.send_json(400, {'ok': False, 'error': 'Prioridad inválida.'})
            if user['role'] == 'student' and not upload:
                return self.send_json(400, {'ok': False, 'error': 'El estudiante debe adjuntar una imagen como evidencia.'})
            location = fields['location'][:160]
            leak_type = fields['type'][:80]
            description = fields['description'][:2000]
            code = 'GC-' + secrets.token_hex(3).upper()
            ev_name = upload[0] if upload else None
            ev_mime = upload[1] if upload else None
            ev_data = upload[2] if upload else None
            with connect() as db:
                report_id = db.insert_returning_id(
                    '''INSERT INTO leaks(report_code,location,leak_type,description,priority,
                       evidence_name,evidence_mime,evidence_data,reporter_id)
                       VALUES(?,?,?,?,?,?,?,?,?)''',
                    (code, location, leak_type, description, fields['priority'], ev_name, ev_mime, ev_data, user['id'])
                )
                db.execute('INSERT INTO access_log(user_id,username,action) VALUES(?,?,?)', (user['id'], user['username'], 'leak_created:' + code))
            return self.send_json(201, {'ok': True, 'report_code': code, 'id': report_id, 'status': 'Pendiente'})
        if path == '/api/leaks/status':
            user = self.session_user()
            if not user:
                return self.send_json(401, {'ok': False, 'error': 'Inicia sesión.'})
            if user['role'] not in MANAGER_ROLES:
                return self.send_json(403, {'ok': False, 'error': 'Solo administración y dirección pueden gestionar estados.'})
            body = json_body(self)
            if not isinstance(body, dict) or body.get('status') not in ('Pendiente', 'En atención', 'Atendida'):
                return self.send_json(400, {'ok': False, 'error': 'Estado inválido.'})
            try:
                leak_id = int(body.get('id'))
            except (ValueError, TypeError):
                return self.send_json(400, {'ok': False, 'error': 'Reporte inválido.'})
            with connect() as db:
                cursor = db.execute('UPDATE leaks SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?', (body['status'], leak_id))
                if not cursor.rowcount:
                    return self.send_json(404, {'ok': False, 'error': 'Reporte no encontrado.'})
                db.execute('INSERT INTO access_log(user_id,username,action) VALUES(?,?,?)', (user['id'], user['username'], f'leak_status:{leak_id}:{body["status"]}'))
            return self.send_json(200, {'ok': True})
        return self.send_json(404, {'ok': False, 'error': 'Ruta no encontrada.'})


if __name__ == '__main__':
    init_db()
    engine = 'PostgreSQL externo' if USE_POSTGRES else f'SQLite local ({DB_PATH})'
    print(f'Gota-Cero disponible en http://{HOST}:{PORT} | Base de datos: {engine}', flush=True)
    ReusableThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
