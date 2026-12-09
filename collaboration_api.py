"""Authenticated shared project notes and attachment downloads."""
import contextlib
import shutil
import sys
import hashlib
import secrets
import tempfile
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from flask import abort, g, jsonify, redirect, request, send_file
from werkzeug.security import check_password_hash
import jobs
from accounts import ACCOUNTS

LIMIT = 1024**3
COOKIE = 'apk_session'


def note_upload_stream():
    stream = tempfile.TemporaryFile(dir=jobs.root())
    write = stream.write

    def bounded_write(data):
        if stream.tell() + len(data) > LIMIT:
            abort(413)
        return write(data)

    stream.write = bounded_write
    return stream


def filename_for_upload(name):
    name = name.replace('\\', '/').split('/')[-1]
    if not name or len(name) > 255 or any(ord(c) < 32 for c in name):
        abort(400, 'Недопустимое имя файла.')
    return name


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def install(app):
    @app.before_request
    def authenticate():
        public = {'login', 'health'}
        if request.method not in ('GET', 'HEAD', 'OPTIONS') and request.headers.get('Origin'):
            if urlsplit(request.headers['Origin']).netloc != request.host:
                abort(403)
        if request.endpoint in public or (request.endpoint == 'static' and request.path in
                ('/static/login.js', '/static/team.css', '/static/lens.svg')):
            return
        token = request.cookies.get(COOKIE, '')
        if token:
            with jobs.database() as db:
                row = db.execute('SELECT login FROM sessions WHERE token=? AND expires>?', (digest(token), time.time())).fetchone()
            if row and row['login'] in ACCOUNTS:
                g.login = row['login']
                return
        if request.path.startswith('/api/'):
            return jsonify(error='Войдите в приложение.'), 401
        return redirect('/login')

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'GET':
            return app.send_static_file('login.html')
        request.max_content_length = 8192
        login = request.form.get('login', '').strip()
        record = ACCOUNTS.get(login, next(iter(ACCOUNTS.values())))
        if not check_password_hash(record[1], request.form.get('password', '')) or login not in ACCOUNTS:
            return jsonify(error='Неверный логин или пароль.'), 401
        token = secrets.token_urlsafe(32)
        with jobs.database() as db:
            db.execute('DELETE FROM sessions WHERE expires<=? OR token=?', (time.time(), digest(request.cookies.get(COOKIE, ''))))
            db.execute('INSERT INTO sessions VALUES (?,?,?)', (digest(token), login, time.time()+86400))
        response = jsonify(name=record[0])
        response.set_cookie(COOKIE, token, max_age=86400, httponly=True, secure=request.is_secure, samesite='Lax')
        return response

    @app.post('/api/logout')
    def logout():
        with jobs.database() as db:
            db.execute('DELETE FROM sessions WHERE token=?', (digest(request.cookies[COOKIE]),))
        response = jsonify(ok=True)
        response.delete_cookie(COOKIE)
        return response

    @app.get('/api/profile')
    def account():
        return jsonify(login=g.login, name=ACCOUNTS[g.login][0])

    @app.route('/api/projects/<project_id>/notes', methods=['GET', 'POST'])
    def notes(project_id):
        if not jobs.get_project(project_id):
            abort(404)
        if request.method == 'GET':
            with jobs.database() as db:
                db.execute('BEGIN')
                rows = db.execute('SELECT * FROM notes WHERE project=? ORDER BY created,id', (project_id,))
                notes_by_id = {row['id']: dict(row, author=ACCOUNTS[row['login']][0], files=[]) for row in rows}
                for note in notes_by_id.values():
                    if note['filename']:
                        note['files'].append(dict(id=note['id'], filename=note['filename'], size=note['size']))
                files = db.execute('SELECT f.* FROM note_files f JOIN notes n ON n.id=f.note WHERE n.project=? ORDER BY f.rowid', (project_id,))
                for file in files:
                    notes_by_id[file['note']]['files'].append(dict(file))
                return jsonify(notes=list(notes_by_id.values()))
        if request.mimetype == 'multipart/form-data':
            request.max_content_length = sys.maxsize
            request.max_form_parts = sys.maxsize
            text = request.form.get('text', '').strip()
            uploads = request.files.getlist('files')
            if not text and not uploads:
                abort(400, 'Введите текст или добавьте файлы.')
            entry = uuid.uuid4().hex
            folder = jobs.root() / 'attachments' / project_id
            with tempfile.TemporaryDirectory(dir=jobs.root()) as stage, contextlib.ExitStack() as rollback:
                files = []
                for upload in uploads:
                    filename = filename_for_upload(upload.filename or '')
                    file_id = uuid.uuid4().hex
                    staged = Path(stage) / file_id
                    with staged.open('wb') as output:
                        shutil.copyfileobj(upload.stream, output, 1024**2)
                    files.append((file_id, entry, filename, staged.stat().st_size))
                with jobs.database() as db:
                    db.execute('BEGIN IMMEDIATE')
                    if not db.execute('SELECT id FROM projects WHERE id=?', (project_id,)).fetchone():
                        abort(404)
                    db.execute('INSERT INTO notes VALUES (?,?,?,?,?,?,?)',
                               (entry, project_id, g.login, text, None, 0, time.time()))
                    db.executemany('INSERT INTO note_files VALUES (?,?,?,?)', files)
                    if files:
                        folder.mkdir(parents=True, exist_ok=True)
                    for file_id, *_ in files:
                        target = folder / file_id
                        (Path(stage) / file_id).replace(target)
                        rollback.callback(target.unlink, missing_ok=True)
                rollback.pop_all()
            return jsonify(id=entry), 201
        entry = uuid.uuid4().hex
        name = request.args.get('filename')
        text = ''
        tmp = None
        try:
            if name is None:
                request.max_content_length = 1024**2
                body = request.get_json()
                text = body.get('text') if isinstance(body, dict) else None
                if not isinstance(text, str) or not text.strip():
                    abort(400, 'Введите текст заметки.')
                text = text.strip()
            else:
                name = name.replace('\\', '/').split('/')[-1]
                if not name or len(name)>255 or any(ord(c)<32 for c in name):
                    abort(400, 'Недопустимое имя файла.')
                request.max_content_length = LIMIT + 1
                if (request.content_length or 0)>LIMIT:
                    abort(413)
                with tempfile.NamedTemporaryFile(dir=jobs.root(), delete=False) as out:
                    tmp = Path(out.name)
                    size = 0
                    while chunk := request.stream.read(1024*1024):
                        size += len(chunk)
                        if size>LIMIT:
                            abort(413)
                        out.write(chunk)
            with jobs.database() as db:
                db.execute('BEGIN IMMEDIATE')
                if not db.execute('SELECT 1 FROM projects WHERE id=?',(project_id,)).fetchone():
                    abort(404)
                db.execute('INSERT INTO notes VALUES (?,?,?,?,?,?,?)',
                           (entry, project_id, g.login, text, name, size if name else 0, time.time()))
                if tmp:
                    folder = jobs.root() / 'attachments' / project_id
                    folder.mkdir(parents=True, exist_ok=True)
                    tmp.replace(folder / entry)
            return jsonify(id=entry), 201
        finally:
            if tmp:
                tmp.unlink(missing_ok=True)

    @app.route('/api/projects/<project_id>/notes/<entry>', methods=['PATCH', 'DELETE'])
    def change_note(project_id, entry):
        with jobs.database() as db:
            db.execute('BEGIN IMMEDIATE')
            note = db.execute('SELECT filename FROM notes WHERE project=? AND id=?', (project_id, entry)).fetchone()
            if note is None:
                abort(404)
            ids = [r[0] for r in db.execute('SELECT id FROM note_files WHERE note=?', (entry,))]
            if note['filename']:
                ids.append(entry)
            if request.method == 'PATCH':
                request.max_content_length = 1024**2
                body = request.get_json()
                text = body.get('text') if isinstance(body, dict) else None
                if not isinstance(text, str) or not (text.strip() or ids):
                    abort(400, 'Введите текст заметки.')
                db.execute('UPDATE notes SET text=? WHERE id=?', (text.strip(), entry))
                return jsonify(ok=True)
            db.execute('DELETE FROM note_files WHERE note=?', (entry,))
            db.execute('DELETE FROM notes WHERE id=?', (entry,))
        for file_id in ids:
            (jobs.root() / 'attachments' / project_id / file_id).unlink(missing_ok=True)
        return jsonify(ok=True)

    @app.get('/api/projects/<project_id>/notes/<entry>/download')
    def attachment(project_id, entry):
        with jobs.database() as db:
            row = db.execute('SELECT filename FROM notes WHERE project=? AND id=? UNION ALL '
                             'SELECT f.filename FROM note_files f JOIN notes n ON f.note=n.id '
                             'WHERE n.project=? AND f.id=?', (project_id, entry, project_id, entry)).fetchone()
        if not row or not row[0]:
            abort(404)
        return send_file(jobs.root()/'attachments'/project_id/entry, as_attachment=True,
                         download_name=row[0], mimetype='application/octet-stream')
