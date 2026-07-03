import os
import traceback

from loguru import logger
from vepe.base import data_dir

def handle_error(e: Exception, operation_name: str, cve_id: str):
    error_path = os.path.join(data_dir, 'errors',operation_name, f'{cve_id}.txt')
    os.makedirs(os.path.dirname(error_path), exist_ok=True)
    with open(error_path, 'w') as f:
        f.write(f'{e}\n')
        f.write('\n'.join(traceback.format_exception(e)))
    logger.error(f'{type(e).__name__}: {e}')
    logger.error(traceback.format_exc())

def no_error_repeat(func):
    operation_name = func.__name__
    def wrapper(cve_id, *args, **kwargs) -> bool:  # success or not
        error_path = os.path.join(data_dir, 'errors',operation_name, f'{cve_id}.txt')
        if os.path.exists(error_path):
            return True
        try:
            func(cve_id, *args, **kwargs)
        except Exception as e:
            handle_error(e, operation_name, cve_id)
            return False
        else:
            return True
    return wrapper
