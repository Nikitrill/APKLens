import os
import tempfile
import threading
import unittest
from concurrent.futures import CancelledError, ThreadPoolExecutor
from unittest.mock import patch

import jobs
import worker
from security_scan.concurrency import resource_lock


class ParallelQueueTests(unittest.TestCase):
    def test_two_jobs_overlap_and_third_waits_even_when_first_fails(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, DATA_DIR=tmp):
            ids = [jobs.create(f'{i}.apk')['id'] for i in range(3)]
            for job_id in ids:
                jobs.update(job_id, state='queued')
            entered = {key: threading.Event() for key in ids}
            release = {key: threading.Event() for key in ids}
            calls = []
            guard = threading.Lock()
            stop = threading.Event()

            def process(job):
                key = job['id']
                with guard:
                    calls.append(key)
                entered[key].set()
                if not release[key].wait(10):
                    raise TimeoutError('test did not release job')
                if key == ids[0]:
                    jobs.update(key, state='failed')
                    raise RuntimeError('simulated worker failure')
                jobs.update(key, state='completed')

            with patch.object(worker, 'process', process), patch.object(worker.logging, 'exception') as log:
                thread = threading.Thread(target=worker.run_queue, args=(stop,))
                thread.start()
                try:
                    self.assertTrue(entered[ids[0]].wait(3))
                    self.assertTrue(entered[ids[1]].wait(3))
                    self.assertFalse(entered[ids[2]].is_set())
                    self.assertEqual(jobs.get(ids[2])['state'], 'queued')
                    release[ids[0]].set()
                    self.assertTrue(entered[ids[2]].wait(3))
                    self.assertEqual(jobs.get(ids[1])['state'], 'running')
                    self.assertCountEqual(calls, ids)
                    log.assert_called_once()
                finally:
                    stop.set()
                    for event in release.values():
                        event.set()
                    thread.join(5)
                self.assertFalse(thread.is_alive())

    def test_resource_wait_is_cancelable_and_other_resources_can_run(self):
        attempted = threading.Event()
        cancelled = threading.Event()

        def check_cancelled():
            attempted.set()
            return cancelled.is_set()

        def waiting():
            with resource_lock('same', check_cancelled):
                self.fail('entered occupied resource')

        with ThreadPoolExecutor(max_workers=2) as pool:
            with resource_lock('same'):
                future = pool.submit(waiting)
                self.assertTrue(attempted.wait(2))
                with resource_lock('different'):
                    cancelled.set()
                with self.assertRaises(CancelledError):
                    future.result(timeout=2)
            with resource_lock('same'):
                pass


if __name__ == '__main__':
    unittest.main()
