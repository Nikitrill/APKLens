"""Durable local queue shared by HTTP workers and one decompilation worker."""
import json
import os
import re
import shutil
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

TERMINAL = ('completed', 'partial', 'failed')
MAX_PENDING_JOBS = 1000


class JobDeleted(ValueError):
    """The owner must stop work and discard artifacts after a user deletion."""


def root():
    path = Path(os.environ.get('DATA_DIR', str(Path(__file__).parent / 'local-data'))).resolve()
    path.mkdir(parents=True, exist_ok=True)
    return path


@contextmanager
def database():
    db = sqlite3.connect(root() / 'jobs.sqlite', timeout=30)
    db.row_factory = sqlite3.Row
    db.execute('CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, created REAL, updated REAL, state TEXT, payload TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS projects (id TEXT PRIMARY KEY, name TEXT NOT NULL, created REAL NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS project_jobs (job_id TEXT PRIMARY KEY, project_id TEXT NOT NULL)')
    db.execute('CREATE INDEX IF NOT EXISTS project_jobs_project ON project_jobs(project_id)')
    db.execute('CREATE TABLE IF NOT EXISTS preferences (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, login TEXT NOT NULL, expires REAL NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS notes (id TEXT PRIMARY KEY, project TEXT NOT NULL, login TEXT NOT NULL, text TEXT, filename TEXT, size INTEGER, created REAL NOT NULL)')
    db.execute('CREATE TABLE IF NOT EXISTS note_files (id TEXT PRIMARY KEY, note TEXT NOT NULL, filename TEXT NOT NULL, size INTEGER NOT NULL)')
    db.execute('CREATE INDEX IF NOT EXISTS note_files_note ON note_files(note)')
    db.execute('CREATE INDEX IF NOT EXISTS notes_project ON notes(project, created)')
    try:
        yield db
        db.commit()
    finally:
        db.close()


def directory(job_id):
    if not re.fullmatch(r'[a-f0-9]{32}', job_id):
        raise ValueError('Invalid job id')
    return root() / job_id


def create(filename, project_id=None):
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        if project_id is not None and not db.execute('SELECT id FROM projects WHERE id=?', (project_id,)).fetchone():
            raise ValueError('Проект не найден.')
        count = db.execute("SELECT COUNT(*) FROM jobs WHERE state NOT IN ('completed','partial','failed')").fetchone()[0]
        if count >= MAX_PENDING_JOBS:
            raise ValueError('Очередь заполнена. Дождитесь завершения текущих задач.')
        job_id = uuid.uuid4().hex
        now = time.time()
        payload = dict(id=job_id, filename=filename, project_id=project_id, state='uploading', stage='Загрузка APK', steps=[], report=None)
        directory(job_id).mkdir()
        db.execute('INSERT INTO jobs VALUES (?, ?, ?, ?, ?)', (job_id, now, now, 'uploading', json.dumps(payload)))
        if project_id:
            db.execute('INSERT INTO project_jobs VALUES (?, ?)', (job_id, project_id))
    return payload


def create_batch(files, project_id, *, containers=None):
    """Publish a fully staged folder atomically; no worker sees a half-uploaded batch."""
    created = []
    try:
        with database() as db:
            db.execute('BEGIN IMMEDIATE')
            if project_id is not None and not db.execute('SELECT id FROM projects WHERE id=?', (project_id,)).fetchone():
                raise ValueError('Проект не найден.')
            count = db.execute("SELECT COUNT(*) FROM jobs WHERE state NOT IN ('completed','partial','failed')").fetchone()[0]
            if count + len(files) > MAX_PENDING_JOBS:
                raise ValueError('Очередь заполнена. Дождитесь завершения текущих задач.')
            now = time.time()
            for index, (source_path, staged) in enumerate(files):
                job_id = uuid.uuid4().hex
                payload = dict(id=job_id, filename=source_path.split('/')[-1], source_path=source_path,
                               project_id=project_id, state='queued', stage='В очереди на обработку', steps=[], report=None)
                if containers and source_path in containers:
                    payload['container'] = containers[source_path]
                created.append(payload)
                directory(job_id).mkdir()
                staged.replace(directory(job_id) / 'input.apk')
                timestamp = now + index * 0.000001
                db.execute('INSERT INTO jobs VALUES (?, ?, ?, ?, ?)',
                           (job_id, timestamp, timestamp, 'queued', json.dumps(payload, ensure_ascii=False)))
                if project_id:
                    db.execute('INSERT INTO project_jobs VALUES (?, ?)', (job_id, project_id))
    except Exception:
        for job in created:
            shutil.rmtree(directory(job['id']), ignore_errors=True)
        raise
    return created


def delete_job(job_id):
    path = directory(job_id)
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT state FROM jobs WHERE id=?', (job_id,)).fetchone()
        if row is None:
            return False
        active = row['state'] in ('running', 'uploading')
        if active:
            path.mkdir(exist_ok=True)
            (path / '.cancelled').touch()
        db.execute('DELETE FROM project_jobs WHERE job_id=?', (job_id,))
        db.execute('DELETE FROM jobs WHERE id=?', (job_id,))
    if not active:
        shutil.rmtree(path, ignore_errors=True)
    return True


def get(job_id):
    directory(job_id)
    with database() as db:
        row = db.execute('SELECT payload FROM jobs WHERE id=?', (job_id,)).fetchone()
    return json.loads(row[0]) if row else None


def update(job_id, **values):
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT payload FROM jobs WHERE id=?', (job_id,)).fetchone()
        if row is None:
            raise JobDeleted('Задача удалена')
        payload = json.loads(row[0])
        payload.update(values)
        db.execute('UPDATE jobs SET updated=?,state=?,payload=? WHERE id=?',
                   (time.time(), payload['state'], json.dumps(payload, ensure_ascii=False), job_id))
    return payload


def claim():
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute("SELECT * FROM jobs WHERE state='queued' ORDER BY created LIMIT 1").fetchone()
        if row is None:
            return None
        payload = json.loads(row['payload'])
        payload.update(state='running', stage='Определение технологий')
        db.execute('UPDATE jobs SET updated=?,state=?,payload=? WHERE id=?',
                   (time.time(), 'running', json.dumps(payload), row['id']))
    return payload


def recover():
    # Exactly one worker service is supported. A previous worker cannot still own a job.
    with database() as db:
        rows = db.execute("SELECT id FROM jobs WHERE state='running'").fetchall()
    for row in rows:
        try:
            update(row['id'], state='failed', stage='Прервано перезапуском worker', error='Загрузите APK повторно.')
        except JobDeleted:
            pass
        shutil.rmtree(directory(row['id']), ignore_errors=True)
    # Deleted jobs cannot be recovered into history after a worker restart.
    for path in root().iterdir():
        if re.fullmatch(r'[a-f0-9]{32}', path.name) and (path / '.cancelled').exists() and get(path.name) is None:
            shutil.rmtree(path, ignore_errors=True)


def cleanup():
    now = time.time()
    with database() as db:
        # Only abandoned uploads expire; reports and archives are retained indefinitely.
        rows = db.execute("SELECT id FROM jobs WHERE state='uploading' AND updated < ?",
                          (now - 3600,)).fetchall()
        for row in rows:
            shutil.rmtree(directory(row['id']), ignore_errors=True)
            db.execute('DELETE FROM jobs WHERE id=?', (row['id'],))
            db.execute('DELETE FROM project_jobs WHERE job_id=?', (row['id'],))


def clean_name(name):
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 80:
        raise ValueError('Введите имя от 1 до 80 символов.')
    return name.strip()


def create_project(name):
    project = dict(id=uuid.uuid4().hex, name=clean_name(name), created=time.time())
    with database() as db:
        db.execute('INSERT INTO projects VALUES (?, ?, ?)', tuple(project.values()))
    return project


def get_project(project_id):
    with database() as db:
        row = db.execute('SELECT * FROM projects WHERE id=?', (project_id,)).fetchone()
    return dict(row) if row else None


def project_for_job(job_id):
    with database() as db:
        row = db.execute('''SELECT p.* FROM projects p
            JOIN project_jobs pj ON pj.project_id=p.id WHERE pj.job_id=?''', (job_id,)).fetchone()
    return dict(row) if row else None


def delete_project(project_id):
    """Delete a project, its job records, and every saved job artifact."""
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        rows = db.execute('SELECT job_id FROM project_jobs WHERE project_id=?', (project_id,)).fetchall()
        if not db.execute('SELECT id FROM projects WHERE id=?', (project_id,)).fetchone():
            return False
        active = db.execute("""SELECT 1 FROM jobs j JOIN project_jobs pj ON pj.job_id=j.id
            WHERE pj.project_id=? AND j.state NOT IN ('completed','partial','failed') LIMIT 1""", (project_id,)).fetchone()
        if active:
            raise ValueError('Дождитесь завершения загрузки и анализа перед удалением проекта.')
        job_ids = [row['job_id'] for row in rows]
        db.execute('DELETE FROM project_jobs WHERE project_id=?', (project_id,))
        db.execute('DELETE FROM jobs WHERE id IN ({})'.format(','.join('?' for _ in job_ids)), job_ids) if job_ids else None
        db.execute('DELETE FROM note_files WHERE note IN (SELECT id FROM notes WHERE project=?)', (project_id,))
        db.execute('DELETE FROM notes WHERE project=?', (project_id,))
        db.execute('DELETE FROM projects WHERE id=?', (project_id,))
    shutil.rmtree(root() / 'attachments' / project_id, ignore_errors=True)
    for job_id in job_ids:
        shutil.rmtree(directory(job_id), ignore_errors=True)
    return True


def rename_project(project_id, name):
    name = clean_name(name)
    with database() as db:
        count = db.execute('UPDATE projects SET name=? WHERE id=?', (name, project_id)).rowcount
    return get_project(project_id) if count else None


def list_projects():
    with database() as db:
        db.execute('BEGIN IMMEDIATE')
        # Preserve tasks from the previous version without rewriting their payloads.
        old = db.execute('SELECT id FROM jobs WHERE id NOT IN (SELECT job_id FROM project_jobs)').fetchall()
        if old:
            legacy_id = '0' * 32
            db.execute('INSERT OR IGNORE INTO projects VALUES (?, ?, ?)', (legacy_id, 'Ранее загруженные APK', time.time()))
            db.executemany('INSERT INTO project_jobs VALUES (?, ?)', [(r['id'], legacy_id) for r in old])
        rows = db.execute('''SELECT p.*, COUNT(j.id) AS job_count,
            SUM(CASE WHEN j.state IN ('uploading','queued','running') THEN 1 ELSE 0 END) AS active_count
            FROM projects p LEFT JOIN project_jobs pj ON pj.project_id=p.id
            LEFT JOIN jobs j ON j.id=pj.job_id GROUP BY p.id ORDER BY p.created DESC, p.id''').fetchall()
    return [dict(row) for row in rows]


def list_project_jobs(project_id):
    with database() as db:
        rows = db.execute('''SELECT j.id,j.created,j.state,j.payload FROM jobs j
            JOIN project_jobs pj ON pj.job_id=j.id WHERE pj.project_id=? ORDER BY j.created DESC''', (project_id,)).fetchall()
    return [dict(id=row['id'], created=row['created'], state=row['state'],
                 filename=json.loads(row['payload'])['filename'],
                 source_path=json.loads(row['payload']).get('source_path', '')) for row in rows]


def profile(name=None):
    with database() as db:
        if name is not None:
            name = clean_name(name)
            db.execute('INSERT OR REPLACE INTO preferences VALUES (?, ?)', ('display_name', name))
        row = db.execute('SELECT value FROM preferences WHERE key=?', ('display_name',)).fetchone()
    return dict(name=row['value'] if row else 'Исследователь', mode='local')
