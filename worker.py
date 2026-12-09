"""One queue owner running at most two isolated APK jobs concurrently."""
import fcntl
import logging
import shutil
import time
import threading
from concurrent.futures import CancelledError, ThreadPoolExecutor

import jobs
from detector import detect_apk
from decompile import decompile


def process(job):
    job_id = job['id']
    work = jobs.directory(job_id)
    started = time.monotonic()
    try:
        report = detect_apk(work / 'input.apk')
        report['apk'] = job['filename']
        if job.get('container'):
            report['container'] = job['container']
            report['warnings'].append('Каждый APK из XAPK анализируется отдельно; OBB и другие файлы контейнера не анализируются.')
        report['upload'] = dict(filename=job['filename'], size_bytes=(work / 'input.apk').stat().st_size,
                                analysis_seconds=round(time.monotonic() - started, 3))
        jobs.update(job_id, report=report, stage='Технологии определены')
        def progress(stage, steps):
            try:
                jobs.update(job_id, stage=stage, steps=steps, report=report)
            except jobs.JobDeleted as exc:
                raise CancelledError('Анализ удалён') from exc
        result = decompile(work / 'input.apk', report, work, progress)
        jobs.update(job_id, state=result['status'], stage='Архив готов', report=report, steps=result['steps'],
                    download_url=f'/api/jobs/{job_id}/download', archive_bytes=(work / 'code.zip').stat().st_size)
    except (jobs.JobDeleted, CancelledError):
        pass
    except Exception as exc:
        logging.exception('Job %s failed', job_id)
        try:
            jobs.update(job_id, state='failed', stage='Не удалось завершить обработку', error=str(exc)[:1000])
        except jobs.JobDeleted:
            pass
    finally:
        if jobs.get(job_id) is None:
            shutil.rmtree(work, ignore_errors=True)
            return
        # A terminal job's project may be deleted while cleanup is starting.
        try:
            remaining = list(work.iterdir())
        except FileNotFoundError:
            remaining = []
        for path in remaining:
            if path.name == 'code.zip':
                continue
            if path.is_dir():
                shutil.rmtree(path, ignore_errors=True)
            else:
                path.unlink(missing_ok=True)


def run_queue(stop=None):
    stop = stop or threading.Event()
    with ThreadPoolExecutor(max_workers=2, thread_name_prefix='apk-job') as pool:
        active = set()
        while not stop.is_set():
            for future in tuple(active):
                if future.done():
                    active.remove(future)
                    try:
                        future.result()
                    except Exception:
                        logging.exception('APK worker task failed')
            jobs.cleanup()
            while len(active) < 2 and not stop.is_set():
                job = jobs.claim()
                if not job:
                    break
                active.add(pool.submit(process, job))
            stop.wait(0.5)


def main():
    with (jobs.root() / 'worker.lock').open('w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        jobs.recover()
        run_queue()


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    main()
