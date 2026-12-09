"""Cancelable resource locks shared by the two threads in the sole worker."""
from concurrent.futures import CancelledError
from contextlib import contextmanager
import threading

_guard = threading.Lock()
_locks = {}


@contextmanager
def resource_lock(key, cancelled=lambda: False):
    with _guard:
        entry = _locks.setdefault(key, [threading.Lock(), 0])
        entry[1] += 1
    acquired = False
    try:
        while not acquired:
            if cancelled():
                raise CancelledError('Анализ удалён')
            acquired = entry[0].acquire(timeout=0.25)
        if cancelled():
            raise CancelledError('Анализ удалён')
        yield
    finally:
        if acquired:
            entry[0].release()
        with _guard:
            entry[1] -= 1
            if entry[1] == 0:
                del _locks[key]
