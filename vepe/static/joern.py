from __future__ import annotations

import json
import os.path
import re
import shutil
import subprocess
import threading
import time
import socket
from typing_extensions import Self

import requests
from loguru import logger

from vepe.base import data_dir, Dictable, project_dir, script_dir
from vepe.processor.base import FrozenRepo
from vepe.utils.schema import check_schema, validate_schema


class Joern(Dictable):
    RUNNING_INSTANCES = dict()
    RUNNING_INSTANCES_LOCK = threading.Lock()

    JOERN_DOCKER_IMAGE = 'ghcr.io/joernio/joern@sha256:3faeee8208493083a3c485ca647e842a59e2313dca0185ee313be71eb2d2a344'
    CONTAINER_PORT = 8080
    HOST_PORT_BASE = 1900
    START_BUSY_WAIT_SEC = 2
    START_TIMEOUT_SEC = 120
    DOCKER_APP_DIR = os.path.join(data_dir, 'joern_app')

    def __init__(self, id_: int, repo: FrozenRepo, vuln_or_fixed: str):
        self.id = id_
        self.port: int | None = None
        self.repo: FrozenRepo = repo
        assert vuln_or_fixed in ['vuln', 'fixed']
        self.vuln_or_fixed = vuln_or_fixed

    @classmethod
    def from_dict(cls, data: dict) -> Joern:
        return cls(
            id_=data['id'],
            repo=FrozenRepo.from_dict(data['repo']),
            vuln_or_fixed=data['vuln_or_fixed'],
        )

    def to_dict(self) -> dict:
        return {
            'id': self.id,
            'repo': self.repo.to_dict(),
            'vuln_or_fixed': self.vuln_or_fixed,
        }

    def start(self, just_parse: bool = False):
        print(f'{self.id}|-| Acquire lock to start joern instance')
        with self.RUNNING_INSTANCES_LOCK:
            assert self.id not in self.RUNNING_INSTANCES, f'Instance with id {self.id} is already running.'
            port = self.HOST_PORT_BASE + self.id
            self.RUNNING_INSTANCES[self.id] = self
        print(f'{self.id}|-| Ensure joern started on port {port}')
        self.ensure_service_started(port)
        print(f'{self.id}|-| Load project {self.repo}')
        self.load_project(port, just_parse=just_parse)
        print(f'{self.id}|-| Set instance')
        self.port = port
        logger.info(f'Joern instance {self.id} started on port {self.port} for repo {self.repo}.')

    def end(self):
        self.port = None
        with self.RUNNING_INSTANCES_LOCK:
            if self.id in self.RUNNING_INSTANCES:
                del self.RUNNING_INSTANCES[self.id]

    @classmethod
    def kill(cls, joern_id: int):
        with cls.RUNNING_INSTANCES_LOCK:
            if joern_id in cls.RUNNING_INSTANCES:
                del cls.RUNNING_INSTANCES[joern_id]

    @classmethod
    def _do_query(cls, port: int, query_str: str, timeout: float = 60.0, with_result: bool = False) -> str | dict:
        url = f'http://127.0.0.1:{port}/query'
        headers = {'Content-Type': 'application/json'}
        payload = {'query': query_str}
        try:
            print(f'{port - cls.HOST_PORT_BASE}|-| HTTP: Send request: ({len(query_str)} chars)')
            resp = requests.post(url, json=payload, headers=headers, timeout=3)
            resp.raise_for_status()
            link = resp.json()
            validate_schema('joern_link', link)
            if not link['success']:
                raise RuntimeError(f'Joern query was not successful: {link}')
            try_count = int(timeout / 0.1)
            for _ in range(try_count):
                print(f'{port - cls.HOST_PORT_BASE}|-| HTTP: Get result')
                resp = requests.get(f'http://127.0.0.1:{port}/result/{link["uuid"]}', timeout=3)
                resp.raise_for_status()
                ret = resp.json()
                if not ret['success'] and ret['err'] == 'No result (yet?) found for specified UUID':
                    time.sleep(0.1)
                    continue
                elif not ret['success']:
                    raise RuntimeError(f'Joern query result retrieval failed: {ret}')
                else:
                    return ret if with_result else ret['stdout']
            raise RuntimeError(f'Joern query result timeout after {timeout} seconds for query {query_str!r}')
        except requests.HTTPError as e:
            raise RuntimeError(
                f'Query failed: {e}, '
                f'status={getattr(e.response, "status_code", None)}, '
                f'body={getattr(e.response, "text", None)}'
            )
        except requests.RequestException as e:
            raise RuntimeError(f'Failed to send query to Joern at {url}: {e}')

    @classmethod
    def test_connection(cls, port: int) -> bool:
        try:
            print(f'{port - cls.HOST_PORT_BASE}|-| Create TCP connection to port {port}')
            with socket.create_connection(('127.0.0.1', port), timeout=1):
                pass
        except Exception:
            return False

        # Try a joern query
        try:
            print(f'{port - cls.HOST_PORT_BASE}|-| Send request to joern service on port {port}')
            ret = cls._do_query(port, 'help')
        except Exception as e:
            print(e)
            return False
        return 'Welcome to the interactive help system.' in ret

    @classmethod
    def ensure_service_started(cls, port: int):
        container_name = f'joern-{port}'
        print(f'{port - cls.HOST_PORT_BASE}|-| Test connection on port {port}')
        if cls.test_connection(port):
            return

        print(f'{port - cls.HOST_PORT_BASE}|-| Stop docker container {container_name}')
        proc = subprocess.run(['docker', 'stop', container_name],
                              check=False, capture_output=True, text=True, timeout=30)
        if proc.returncode != 0:
            logger.warning(f'docker stop failed: {proc.returncode}, stdout={proc.stdout}, stderr={proc.stderr}')
        cmd = [
            'docker',
            'run',
            '-d',
            '--rm',
            '--name',
            container_name,
            '-v',
            f'{cls.DOCKER_APP_DIR}:/app:rw',
            '-p',
            f'{port}:{cls.CONTAINER_PORT}',
            cls.JOERN_DOCKER_IMAGE,
            'joern',
            '--server',
            '--server-host',
            '0.0.0.0',
            '--server-port',
            f'{cls.CONTAINER_PORT}',
        ]
        print(f'{port - cls.HOST_PORT_BASE}|-| Start docker container {container_name}')
        proc = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=60)
        if proc.returncode != 0:
            raise RuntimeError(f'docker run failed: {proc.returncode}, stdout={proc.stdout}, stderr={proc.stderr}')
        else:
            deadline = time.time() + cls.START_TIMEOUT_SEC
            print(f'{port - cls.HOST_PORT_BASE}|-| Wait for joern service to be ready on port {port}')
            while time.time() < deadline:
                print(f'{port - cls.HOST_PORT_BASE}|-| Testing joern service on port {port}')
                if cls.test_connection(port):
                    return
                time.sleep(cls.START_BUSY_WAIT_SEC)
            raise RuntimeError(f'Joern service timeout on port {port} in {cls.START_TIMEOUT_SEC} seconds')

    def load_project(self, port: int, just_parse: bool = False):
        path_host = os.path.join(self.DOCKER_APP_DIR, self.repo.get_full_underline_name(self.vuln_or_fixed))
        path_container = os.path.join('/app', self.repo.get_full_underline_name(self.vuln_or_fixed))
        if not os.path.exists(path_host):
            repo_path = self.repo.get_path(self.vuln_or_fixed)
            if repo_path is None:
                raise RuntimeError(f'Repo {self.repo} is not cloned')
            shutil.copytree(repo_path, path_host)  # TODO: link .git folder and checkout
        path_bin_host = os.path.join(path_host, 'cpg.bin')
        path_bin_container = os.path.join(path_container, 'cpg.bin')
        if not os.path.isfile(path_bin_host):
            logger.debug(f'Generating CPG for project {self.repo} at {path_container}({path_host})')
            exit_code = os.system(f'docker exec joern-{port} joern-parse {path_container} -o {path_bin_container}')
            if exit_code != 0:
                raise RuntimeError(f'Failed to generate CPG for project {self.repo.underline_name}, exit code: {exit_code}')
        if just_parse:
            return
        ret_obj = self._do_query(port, f'importCpg("{path_bin_container}")', with_result=True)
        ret = ret_obj.get('stdout', '') if isinstance(ret_obj, dict) else str(ret_obj)
        match = re.match(r'.+Cpg\[Graph\[(\d+) nodes]].+$', ret)
        if match is None:
            stderr = ret_obj.get('stderr', '') if isinstance(ret_obj, dict) else ''
            # Keep a single-line error to avoid breaking existing monitor regex classification.
            stderr_oneline = re.sub(r'\s+', ' ', stderr).strip()
            if stderr_oneline:
                raise RuntimeError(
                    f'Failed to load project {self.repo.underline_name}, output: {ret}; stderr: {stderr_oneline}'
                )
            raise RuntimeError(f'Failed to load project {self.repo.underline_name}, output: {ret}')
        logger.debug(f'Loaded project {self.repo} with {match.group(1)} nodes.')

    def query(self, query_str: str) -> str:
        assert self.port is not None, 'The instance is not started.'
        ret = self._do_query(self.port, query_str)
        return ret

    def query_script(self, script_name: str, **param) -> dict | list:
        script_path = os.path.join(script_dir, f'{script_name}.scala')
        assert os.path.isfile(script_path), f'Script file {script_path} does not exist.'
        with open(script_path, encoding='utf-8') as f:
            query_template = f.read().replace('{', '{{').replace('}', '}}').replace('{{{{', '{').replace('}}}}', '}')
        query_str = query_template.format(**param)
        result_str = self.query(query_str)
        # print(result_str)
        last_line = result_str.strip().rpartition('\n')[-1]
        start = '\x1b[33mval\x1b[0m \x1b[36mret\x1b[0m: \x1b[32mString\x1b[0m = "'
        end = '"'
        assert last_line.startswith(start) and last_line.endswith(end), f'Failed to parse joern query result:\n{result_str}'
        result_text = last_line[len(start):-len(end)]
        if result_text.startswith('""') and result_text.endswith('""'):
            result_text = result_text[2:-2]
        else:
            result_text = result_text.replace('\\"', '"')
        # print(result_text)
        print(f'{self.id}|-| query({len(query_str)} chars) -> result({len(result_text)} chars)')
        try:
            result_json = json.loads(result_text)
        except json.JSONDecodeError as e:
            raise RuntimeError(f'Failed to parse joern query JSON result: {e}\nResult text:\n{result_text}\nFull output:\n{result_str}')
        return result_json
