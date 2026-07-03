import os
import json
from typing import Callable
from vepe.base import data_dir

def filter_tasks(cve_list: list[str], operation_name: str, result_name: str,
                 result_validator: Callable | None = None) -> list[str]:
    ret = []
    for cve_id in cve_list:
        path = os.path.join(data_dir, result_name, f"{cve_id}.json")
        if os.path.exists(path):
            if result_validator is not None:
                with open(path, 'r') as f:
                    result = json.load(f)
                if result_validator(result):
                    continue
            else:
                continue
        error_path = os.path.join(data_dir, 'errors', operation_name, f"{cve_id}.txt")
        if os.path.exists(error_path):
            continue
        ret.append(cve_id)
    return ret
