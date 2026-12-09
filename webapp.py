"""HTTP interface for the local APK profiler."""
import tempfile
import time
import zlib
import shutil
import re
from zipfile import ZipFile, BadZipFile
from pathlib import Path

from flask import Flask, Request, jsonify, request, send_file
from collaboration_api import install, note_upload_stream
import jobs
from package_upload import prepare, supported
from werkzeug.exceptions import HTTPException
from detector import DetectionError, detect_apk

app = Flask(__name__, static_folder='static', static_url_path='/static')
UPLOAD_LIMIT = 1024 * 1024 * 1024
BATCH_UPLOAD_LIMIT = 5 * 1024**3
app.config['MAX_CONTENT_LENGTH'] = UPLOAD_LIMIT + 1024 * 1024


class UploadRequest(Request):
    def _get_file_stream(self, total_content_length, content_type, filename=None, content_length=None):
        if self.endpoint == 'notes' and self.mimetype == 'multipart/form-data':
            return note_upload_stream()
        if self.path == '/api/jobs/batch':
            # Folder uploads may exceed tmpfs; spool to the persistent data disk.
            return tempfile.TemporaryFile(mode='w+b', dir=jobs.root())
        return super()._get_file_stream(total_content_length, content_type, filename, content_length)


app.request_class = UploadRequest
install(app)


@app.before_request
def folder_upload_limits():
    if request.path == '/api/jobs/batch' and request.method == 'POST':
        request.max_content_length = BATCH_UPLOAD_LIMIT + 16 * 1024**2
        request.max_form_parts = jobs.MAX_PENDING_JOBS + 10
        # Multipart spooling plus staged inputs coexist until the request closes.
        required = 2 * (request.content_length or BATCH_UPLOAD_LIMIT) + 2 * 1024**3
        if shutil.disk_usage(jobs.root()).free < required:
            return jsonify(error='Недостаточно места на сервере для загрузки папки.'), 507


@app.get('/')
def index():
    return app.send_static_file('index.html')


@app.get('/api/health')
def health():
    return jsonify(status='ok', max_upload_bytes=UPLOAD_LIMIT, max_folder_bytes=BATCH_UPLOAD_LIMIT)


@app.route('/api/projects', methods=['GET', 'POST'])
def projects_api():
    if request.method == 'GET':
        return jsonify(projects=jobs.list_projects())
    body = request.get_json(silent=True)
    try:
        return jsonify(jobs.create_project(body.get('name') if isinstance(body, dict) else None)), 201
    except ValueError as exc:
        return jsonify(error=str(exc)), 400


@app.route('/api/projects/<project_id>', methods=['GET', 'PATCH', 'DELETE'])
def project_api(project_id):
    project = jobs.get_project(project_id)
    if not project:
        return jsonify(error='Проект не найден.'), 404
    if request.method == 'DELETE':
        try:
            deleted = jobs.delete_project(project_id)
        except ValueError as exc:
            return jsonify(error=str(exc)), 409
        return jsonify(deleted=True) if deleted else (jsonify(error='Проект не найден.'), 404)
    if request.method == 'PATCH':
        body = request.get_json(silent=True)
        try:
            return jsonify(jobs.rename_project(project_id, body.get('name') if isinstance(body, dict) else None))
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
    return jsonify(project=project, jobs=jobs.list_project_jobs(project_id))


@app.post('/api/analyze')
def analyze():
    upload = request.files.get('apk')
    if not upload or not upload.filename:
        return jsonify(error='Выберите APK или XAPK-файл.'), 400
    name = upload.filename.replace('\\', '/').split('/')[-1]
    if not supported(name):
        return jsonify(error='Поддерживаются файлы .apk и .xapk.'), 400
    started = time.monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix='apk-') as directory:
            target = Path(directory) / 'input.apk'
            size = 0
            with target.open('wb') as out:
                while chunk := upload.stream.read(1024 * 1024):
                    size += len(chunk)
                    if size > UPLOAD_LIMIT:
                        return jsonify(error='APK превышает лимит 1 GiB.'), 413
                    out.write(chunk)
            files, containers = prepare(target, name, Path(directory) / 'packages')
            reports = []
            for source_path, package in files:
                item = detect_apk(package)
                item['apk'] = source_path
                if source_path in containers:
                    item['container'] = containers[source_path]
                reports.append(item)
            report = dict(reports[0])
            if containers:
                report['packages'] = reports
            report['apk'] = name
            report['upload'] = dict(filename=name, size_bytes=size,
                                    analysis_seconds=round(time.monotonic() - started, 3))
            return jsonify(report)
    except (DetectionError, zlib.error) as exc:
        return jsonify(error=str(exc)), 422


@app.post('/api/jobs')
def submit_job():
    upload = request.files.get('apk')
    if not upload or not upload.filename:
        return jsonify(error='Выберите APK или XAPK-файл.'), 400
    name = upload.filename.replace('\\', '/').split('/')[-1]
    if not supported(name):
        return jsonify(error='Поддерживаются файлы .apk и .xapk.'), 400
    project_id = request.form.get('project_id')
    if project_id is not None and not jobs.get_project(project_id):
        return jsonify(error='Проект не найден.'), 404
    if shutil.disk_usage(jobs.root()).free < 2 * 1024**3:
        return jsonify(error='Недостаточно места на сервере для новой задачи.'), 507
    if name.lower().endswith('.xapk'):
        with tempfile.TemporaryDirectory(prefix='xapk-', dir=jobs.root()) as temporary:
            target = Path(temporary) / 'input.xapk'
            size = 0
            with target.open('wb') as output:
                while chunk := upload.stream.read(1024 * 1024):
                    size += len(chunk)
                    if size > UPLOAD_LIMIT:
                        return jsonify(error='XAPK превышает лимит 1 GiB.'), 413
                    output.write(chunk)
            if not size:
                return jsonify(error='Файл пустой.'), 400
            try:
                files, containers = prepare(target, name, Path(temporary) / 'packages')
                if shutil.disk_usage(jobs.root()).free < sum(p.stat().st_size for _, p in files) + 2 * 1024**3:
                    return jsonify(error='Недостаточно места для обработки XAPK.'), 507
                created = jobs.create_batch(files, project_id, containers=containers)
            except DetectionError as exc:
                return jsonify(error=str(exc)), 422
            except ValueError as exc:
                return jsonify(error=str(exc)), 409
        return jsonify(id=created[0]['id'], status_url=f"/api/jobs/{created[0]['id']}",
                       jobs=[dict(id=j['id'], filename=j['filename'], source_path=j['source_path']) for j in created]), 202
    try:
        job = jobs.create(name, project_id)
    except ValueError as exc:
        return jsonify(error=str(exc)), 429
    target = jobs.directory(job['id']) / 'input.apk'
    try:
        size = 0
        with target.open('wb') as out:
            while chunk := upload.stream.read(1024 * 1024):
                if (target.parent / '.cancelled').exists():
                    raise jobs.JobDeleted('Загрузка удалена')
                size += len(chunk)
                if size > UPLOAD_LIMIT:
                    jobs.update(job['id'], state='failed', stage='Превышен лимит загрузки')
                    target.unlink(missing_ok=True)
                    return jsonify(error='APK превышает лимит 1 GiB.'), 413
                out.write(chunk)
        if not size:
            target.unlink(missing_ok=True)
            jobs.update(job['id'], state='failed', stage='Файл пустой')
            return jsonify(error='Файл пустой.'), 400
        jobs.update(job['id'], state='queued', stage='В очереди на обработку')
        return jsonify(id=job['id'], status_url=f"/api/jobs/{job['id']}"), 202
    except jobs.JobDeleted:
        shutil.rmtree(target.parent, ignore_errors=True)
        return jsonify(error='Загрузка удалена.'), 410
    except Exception:
        target.unlink(missing_ok=True)
        try:
            jobs.update(job['id'], state='failed', stage='Ошибка загрузки')
        except jobs.JobDeleted:
            shutil.rmtree(target.parent, ignore_errors=True)
        raise


@app.post('/api/jobs/batch')
def submit_batch():
    project_id = request.form.get('project_id')
    if not project_id or not jobs.get_project(project_id):
        return jsonify(error='Проект не найден.'), 404
    uploads = request.files.getlist('apks')
    if not uploads:
        return jsonify(error='В папке нет APK/XAPK-файлов.'), 400
    if len(uploads) > jobs.MAX_PENDING_JOBS:
        return jsonify(error='В одной загрузке допускается до 1000 APK/XAPK.'), 400
    entries, total = [], 0
    for upload in uploads:
        name = (upload.filename or '').replace('\\', '/')
        if (not name or name.startswith('/') or any(p in ('', '.', '..') for p in name.split('/'))
                or ':' in name or '\x00' in name or len(name) > 4096 or not supported(name)):
            return jsonify(error='Папка содержит недопустимое имя APK/XAPK.'), 400
        upload.stream.seek(0, 2)
        size = upload.stream.tell()
        upload.stream.seek(0)
        total += size
        if size > UPLOAD_LIMIT:
            return jsonify(error='APK превышает лимит 1 GiB: ' + name[-200:]), 413
        if total > BATCH_UPLOAD_LIMIT:
            return jsonify(error='Размер APK/XAPK в папке превышает лимит 5 GiB.'), 413
        if not size:
            return jsonify(error='Пустой APK: ' + name[-200:]), 400
        entries.append((name, upload))
    with tempfile.TemporaryDirectory(prefix='folder-', dir=jobs.root()) as temporary:
        files, containers, expanded = [], {}, 0
        for index, (name, upload) in enumerate(entries):
            path = Path(temporary) / str(index)
            with path.open('wb') as output:
                shutil.copyfileobj(upload.stream, output, 1024 * 1024)
            try:
                prepared, metadata = prepare(path, name, Path(temporary) / f'packages-{index}',
                                             max_bytes=BATCH_UPLOAD_LIMIT - expanded)
            except DetectionError as exc:
                return jsonify(error=str(exc)), 422
            expanded += sum(p.stat().st_size for _, p in prepared)
            if expanded > BATCH_UPLOAD_LIMIT:
                return jsonify(error='Распакованные APK превышают лимит 5 GiB.'), 413
            files.extend(prepared)
            containers.update(metadata)
            if len(files) > jobs.MAX_PENDING_JOBS:
                return jsonify(error='После распаковки допускается до 1000 APK.'), 409
        try:
            created = jobs.create_batch(files, project_id, containers=containers)
        except ValueError as exc:
            return jsonify(error=str(exc)), 409
    return jsonify(jobs=[dict(id=j['id'], filename=j['filename'], source_path=j['source_path']) for j in created],
                   total_bytes=total), 202


def find_job(job_id):
    try:
        return jobs.get(job_id)
    except ValueError:
        return None


@app.get('/api/jobs/<job_id>')
def job_status(job_id):
    job = find_job(job_id)
    return jsonify(job) if job else (jsonify(error='Задача не найдена.'), 404)


@app.delete('/api/jobs/<job_id>')
def delete_job(job_id):
    try:
        deleted = jobs.delete_job(job_id)
    except ValueError:
        deleted = False
    return jsonify(deleted=True) if deleted else (jsonify(error='Задача не найдена.'), 404)


@app.get('/api/jobs/<job_id>/download')
def download_job(job_id):
    job = find_job(job_id)
    if not job:
        return jsonify(error='Архив не найден.'), 404
    path = jobs.directory(job_id) / 'code.zip'
    if job['state'] not in ('completed', 'partial') or not path.is_file():
        return jsonify(error='Архив ещё не готов.'), 409
    project = jobs.project_for_job(job_id)
    name = project['name'] if project else 'apk-code'
    name = re.sub(r'[\\/:*?"<>|\x00-\x1f\x7f]', '_', name).strip(' .') or 'apk-code'
    return send_file(path, as_attachment=True, download_name=name + '.zip', mimetype='application/zip', conditional=True)


@app.get('/api/jobs/<job_id>/source')
def source_file(job_id):
    job = find_job(job_id)
    if not job:
        return jsonify(error='Задача не найдена.'), 404
    relative = request.args.get('path', '')
    if not relative or relative.startswith('/') or '\\' in relative or any(
            part in ('', '.', '..') for part in relative.split('/')):
        return jsonify(error='Некорректный путь файла.'), 400
    archive_path = jobs.directory(job_id) / 'code.zip'
    if job['state'] not in ('completed', 'partial') or not archive_path.is_file():
        return jsonify(error='Архив ещё не готов.'), 409
    # Resolve only exact relative paths; never extract APK-controlled paths to disk.
    candidates = ['apk-code/java/sources/' + relative, 'apk-code/java/resources/' + relative]
    if request.args.get('scope') == 'output':
        if relative.split('/')[0] not in ('java', 'android', 'csharp', 'native', 'flutter', 'payload'):
            return jsonify(error='Некорректный путь исходника.'), 400
        candidates = ['apk-code/' + relative]
    try:
        with ZipFile(archive_path) as archive:
            for name in candidates:
                try:
                    info = archive.getinfo(name)
                except KeyError:
                    continue
                if info.is_dir():
                    continue
                if info.file_size > 16 * 1024 * 1024:
                    return jsonify(error='Файл слишком большой для просмотра; скачайте архив.'), 413
                content = archive.read(info)
                return app.response_class(content, mimetype='text/plain', headers={
                    'X-Content-Type-Options': 'nosniff',
                    'Content-Security-Policy': "default-src 'none'; sandbox",
                })
    except (BadZipFile, OSError):
        return jsonify(error='Не удалось прочитать архив.'), 409
    return jsonify(error='Файл из отчёта MobSF отсутствует в архиве JADX этого анализа.'), 404


@app.errorhandler(HTTPException)
def http_error(error):
    limit = 'Папка слишком большая или содержит слишком много файлов. Лимит — 5 GiB и 1000 APK.' if request.path == '/api/jobs/batch' else 'Файл слишком большой. Лимит — 1 GiB.'
    message = limit if error.code == 413 else error.description
    return jsonify(error=message), error.code


@app.errorhandler(Exception)
def unexpected_error(error):
    app.logger.exception('APK analysis failed')
    return jsonify(error='Ошибка анализа на сервере. Попробуйте другой APK или проверьте журнал приложения.'), 500


@app.after_request
def headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    response.headers['Cache-Control'] = 'no-store'
    return response
