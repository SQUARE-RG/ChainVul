from __future__ import annotations

import abc
import os.path

from charset_normalizer import from_bytes
import json
import pytz
from typing_extensions import Self

TIME_ZONE = pytz.timezone('Asia/Shanghai')
project_dir = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))
prompt_dir = os.path.join(project_dir, 'prompt')
data_dir = os.path.join(project_dir, 'data')
log_dir = os.path.join(project_dir, 'log')
script_dir = os.path.join(project_dir, 'script')
plot_dir = os.path.join(project_dir, 'plot')


class Dictable(abc.ABC):
    DATA_NAME = None

    @classmethod
    @abc.abstractmethod
    def from_dict(cls, data: dict) -> Self:
        pass

    @abc.abstractmethod
    def to_dict(self) -> dict:
        pass

    @classmethod
    def load(cls, path: str) -> Self:
        with open(path) as f:
            return cls.from_dict(json.load(f))

    def save(self, path: str):
        with open(path, 'w') as f:
            json.dump(self.to_dict(), f, indent=4, ensure_ascii=False)

    @classmethod
    def get_all_names(cls) -> list[str]:
        ret = []
        for filename in os.listdir(os.path.join(data_dir, cls.DATA_NAME)):
            name, _, ext = filename.rpartition('.')
            if ext == 'json':
                ret.append(name)
        return ret

    @classmethod
    def load_data(cls, name: str, safe: bool = False) -> Self:
        assert cls.DATA_NAME is not None
        path = os.path.join(data_dir, cls.DATA_NAME, f'{name}.json')
        if safe and not os.path.exists(path):
            return None
        return cls.load(path)

    def save_data(self, name: str):
        assert self.DATA_NAME is not None
        self.save(os.path.join(data_dir, self.DATA_NAME, f'{name}.json'))

    def copy(self) -> Self:
        return self.from_dict(self.to_dict())


Structured = Dictable | list[Dictable]


class Error(Dictable, Exception):
    @classmethod
    def from_dict(cls, data: dict) -> Self:
        return cls(data['message'])

    def to_dict(self) -> dict:
        return {'message': str(self)}


class BinaryFileError(Exception):
    def __init__(self, path: str):
        self.path = path
        super().__init__(f'Binary file detected: {path}')

class UnableDecodeFileError(Exception):
    def __init__(self, path: str, candidates: list[str], errors: list[str]):
        self.path = path
        self.candidates = candidates
        self.errors = errors
        super().__init__(f'Unable to decode file {path}. Tried encodings: {", ".join(candidates)}. '
                         f'Decode errors: {" | ".join(errors)}')


def _looks_like_binary(raw: bytes) -> bool:
    if len(raw) == 0:
        return False
    if b'\x00' in raw:
        return True

    sample = raw[:4096]
    non_text_count = 0
    for b in sample:
        if b in (9, 10, 13):
            continue
        if 32 <= b <= 126:
            continue
        if 128 <= b <= 255:
            continue
        non_text_count += 1
    return non_text_count / len(sample) > 0.30


def read_text_with_auto_encoding(path: str) -> str:
    with open(path, 'rb') as f:
        raw = f.read()

    if len(raw) == 0:
        return ''

    if _looks_like_binary(raw):
        raise BinaryFileError(path)

    detected_match = from_bytes(raw).best()
    candidates: list[str] = []
    detected_encoding = detected_match.encoding if detected_match else None
    if isinstance(detected_encoding, str) and detected_encoding:
        candidates.append(detected_encoding)

    existing = {enc.lower() for enc in candidates}
    for fallback in ('utf-8', 'utf-8-sig'):
        if fallback.lower() not in existing:
            candidates.append(fallback)

    errors: list[str] = []
    for encoding in candidates:
        try:
            return raw.decode(encoding).replace('\x0c', '\n')
        except UnicodeDecodeError as e:
            errors.append(f'{encoding}: {e}')

    raise UnableDecodeFileError(path, candidates, errors)

def read_lines_with_auto_encoding(path: str) -> list[str]:
    return read_text_with_auto_encoding(path).splitlines(keepends=True)
