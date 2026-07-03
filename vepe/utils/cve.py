import re
import os
import json
from vepe.base import data_dir

def load_cve_data(cve_id: str) -> dict:
    match = re.match(r"^CVE-(\d{4})-(\d{4,})$", cve_id)
    if not match:
        raise ValueError(f"Invalid CVE ID format: {cve_id}")
    year, number = match.groups()
    path = os.path.join(data_dir, 'cvelistV5-main', 'cves', year, f'{number[:-3]}xxx', f'{cve_id}.json')
    if not os.path.isfile(path):
        raise FileNotFoundError(f"CVE data file not found: {path}")
    with open(path, 'r', encoding='utf-8') as f:
        cve_data = json.load(f)
    return cve_data

def get_ref_links(data: dict) -> list[str]:
    
    urls: list[str] = []
    seen: set[str] = set()

    def _add(url: object) -> None:
        if isinstance(url, str) and url and url not in seen:
            seen.add(url)
            urls.append(url)

    def _walk(obj: object) -> None:
        if isinstance(obj, dict):
            refs = obj.get("references")
            if isinstance(refs, list):
                for ref in refs:
                    if isinstance(ref, dict):
                        _add(ref.get("url"))
            for v in obj.values():
                _walk(v)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item)

    _walk(data)
    
    
    data_str = json.dumps(data)
    match = re.findall(r'http[s]?://[^\s"\'>]+', data_str)
    matched_links = set(match)
    return list(set(urls) | matched_links)
