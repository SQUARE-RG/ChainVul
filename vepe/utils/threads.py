import traceback
from threading import Thread, Lock
from queue import Queue, Empty
from typing import Callable

from tqdm import tqdm


def worker(tid: int, q: Queue, pbar: tqdm, results: list, results_lock: Lock,
           run_func: Callable, error_handler: Callable | None, final_handler: Callable | None):
    while True:
        print(f'New loop in thread #{tid}')
        try:
            task = q.get_nowait()
        except Empty:
            break
        try:
            print(f'Run func in thread #{tid} for task {task!r}')
            res = run_func(tid, task)
            if results is not None:
                with results_lock:
                    results.append(res)
        except Exception as e:
            if error_handler is None:
                print(f"task {task!r} raised exception: {e}")
                traceback.print_exception(e)
            else:
                error_handler(tid, task, e)
        finally:
            if final_handler is not None:
                final_handler(tid, task)
            pbar.update(1)
            q.task_done()


def run_tasks_with_threads(tasks, run_func, max_workers=5, collect_results=True, desc: str = '',
                           error_handler=None, final_handler=None):
    q = Queue()
    for t in tasks:
        q.put(t)

    results = [] if collect_results else None
    results_lock = Lock()

    num_workers = min(max_workers, q.qsize())

    with tqdm(total=q.qsize(), desc=desc) as pbar:
        threads = []
        for tid in range(num_workers):
            th = Thread(target=worker,
                        args=(tid, q, pbar, results, results_lock, run_func, error_handler, final_handler))
            th.start()
            threads.append(th)
        for th in threads:
            th.join()

    return results
