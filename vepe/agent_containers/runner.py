from __future__ import annotations

import abc
import atexit
import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from dotenv import load_dotenv
from loguru import logger

from vepe.process import LLMCost, LLMCostRecorder

load_dotenv()


class ResultParser(abc.ABC):
    def __init__(self) -> None:
        self.recorder: LLMCostRecorder
    
    def parse(
        self,
        raw: dict,
        start_time: float | None,
        end_time: float | None,
        name: str = "detect_agent",
    ) -> dict:
        self.recorder = LLMCostRecorder()
        self._parse(raw, start_time=start_time, end_time=end_time, name=name)
        return self.recorder.to_dict()

    def _add_multi_call_record(
        self,
        *,
        name: str,
        calls: list[LLMCost],
        start_time: float | None,
        end_time: float | None,
    ) -> None:
        self.recorder.add(
            LLMCostRecorder.UsageRecord(
                name=name,
                start_time=start_time,
                end_time=end_time,
                calls=calls,
            )
        )
        
    @abc.abstractmethod
    def _parse(
        self,
        raw: dict,
        start_time: float | None,
        end_time: float | None,
        name: str,
    ) -> None:
        pass

class SmokeResultParser(ResultParser):
    def _parse(
        self,
        raw: dict,
        start_time: float | None,
        end_time: float | None,
        name: str,
    ) -> None:
        self._add_multi_call_record(
            name=name,
            calls=[],
            start_time=start_time,
            end_time=end_time,
        )

class MSAResultParser(ResultParser):
    def _parse(
        self,
        raw: dict,
        start_time: float | None,
        end_time: float | None,
        name: str,
    ) -> None:
        calls: list[LLMCost] = []
        for msg in raw['data']['messages']:
            if msg['role'] != 'assistant':
                continue
            model = msg['extra']['response']['model']
            prompt_token = msg['extra']['response']['usage']['prompt_tokens']
            completion_token = msg['extra']['response']['usage']['completion_tokens']
            calls.append(LLMCost(
                model=model,
                prompt_tokens=prompt_token,
                completion_tokens=completion_token,
                start_time=start_time,
                end_time=end_time,
            ))
        self._add_multi_call_record(
            name=name,
            calls=calls,
            start_time=start_time,
            end_time=end_time,
        )

class OpenCodeResultParser(ResultParser):
    def _parse(
        self,
        raw: dict,
        start_time: float | None,
        end_time: float | None,
        name: str,
    ) -> None:
        calls: list[LLMCost] = []
        for msg in raw['data']['messages']:
            info = msg['info']
            if info['role'] != 'assistant':
                continue
            model = info['modelID']
            prompt_token = info['tokens']['input']
            completion_token = info['tokens']['output']
            calls.append(LLMCost(
                model=model,
                prompt_tokens=prompt_token,
                completion_tokens=completion_token,
                start_time=start_time,
                end_time=end_time,
            ))
        self._add_multi_call_record(
            name=name,
            calls=calls,
            start_time=start_time,
            end_time=end_time,
        )
        return None

def get_parser(agent_name: str) -> ResultParser:
    return {
        'smoke': SmokeResultParser,
        'msa': MSAResultParser,
        'opencode': OpenCodeResultParser,
    }[agent_name]()

@dataclass
class RuntimeCheckResult:
    ok: bool
    image_exists: bool
    container_running_long_enough: bool
    container_running_seconds: float
    details: list[str]


class AgentRunner:
    USER_ID = 2000
    AGENT_FILE_FOLDER = Path(__file__).resolve().parent / "agents"
    AGENT_NAMES = [p.name for p in AGENT_FILE_FOLDER.iterdir() if p.is_dir()]

    def __init__(
        self,
        agent_name: str,
        run_id: int,
        runtime_repo_path: str,
        run_config: dict,
        wait_timeout_seconds: int = 1800,
        wait_interval_seconds: float = 1.0,
        debug_mode: bool = False,
        quiet: bool = False,
    ) -> None:
        assert agent_name in self.AGENT_NAMES, f"Invalid agent name: {agent_name}. Must be one of: {', '.join(self.AGENT_NAMES)}"
        self.agent_name = agent_name
        self.run_id = run_id
        self.runtime_repo_path = Path(runtime_repo_path).resolve()
        self.compose_file = (self.AGENT_FILE_FOLDER / agent_name / "docker-compose.yml").resolve()
        self.service_name = agent_name
        self.container_mount_path = "/workspace"
        output_json_in_container = Path("/workspace/agent_final_result.json")
        self.output_json_relative_path = output_json_in_container.relative_to(self.container_mount_path)
        answer_json_in_container = Path("/workspace/vulnerability_detect_result.json")
        self.answer_json_relative_path = answer_json_in_container.relative_to(self.container_mount_path)
        self.run_config = run_config
        self.container_name = f"ac-{agent_name}-{run_id}"
        self.wait_timeout_seconds = wait_timeout_seconds
        self.wait_interval_seconds = wait_interval_seconds
        self.debug_mode = debug_mode
        self.quiet = quiet

        self._repo_dir: Optional[Path] = None
        self._override_compose_file: Optional[Path] = None
        self._atexit_registered = False

    def run(self) -> tuple[str | None, dict, dict]:
        # self.ensure_runtime_ready()
        self.prepare_runtime_dir()
        self._register_atexit_cleanup()
        try:
            self.compose_run()
            return self.wait_output_json()
        finally:
            self.cleanup_container()
            self.cleanup_runtime_dir()
            self._unregister_atexit_cleanup()

    def prepare_runtime_dir(self) -> Path:
        if not self.runtime_repo_path.exists() or not self.runtime_repo_path.is_dir():
            raise FileNotFoundError(f"Runtime repository path does not exist: {self.runtime_repo_path}")
        if not self.compose_file.exists() or not self.compose_file.is_file():
            raise FileNotFoundError(f"Compose file does not exist: {self.compose_file}")

        self._repo_dir = self.runtime_repo_path

        run_config_path = self._repo_dir / "agent_run_config.json"
        run_config_path.write_text(
            json.dumps(self.run_config, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

        self._run_cmd(["chmod", "-R", "777", str(self._repo_dir)], quiet=self.quiet)

        override = {
            "services": {
                self.service_name: {
                    "container_name": self.container_name,
                    "volumes": [f"{self._repo_dir}:{self.container_mount_path}:rw"],
                }
            }
        }
        self._override_compose_file = self._repo_dir.parent / "compose.override.json"
        self._override_compose_file.write_text(json.dumps(override), encoding="utf-8")
        return self._repo_dir

    def compose_run(self) -> None:
        self._require_runtime_ready()
        assert self._override_compose_file is not None
        if self._container_exists(self.container_name):
            raise RuntimeError(
                f"Container already exists: {self.container_name}. "
                "Please remove it before starting a new run."
            )
        cmd = [
                "docker",
                "compose",
                "-f",
                str(self.compose_file),
                "-f",
                str(self._override_compose_file),
                "run",
                "-d" if self.quiet else "",
                "--name",
                self.container_name,
                "--rm",
                self.service_name,
            ]
        cmd = [word for word in cmd if word != '']
        self._run_cmd(cmd, quiet=self.quiet)

    def cleanup_container(self) -> None:
        logger.debug(f"Clean up container: {self.container_name}")
        if self._container_exists(self.container_name):
            self._run_cmd(["docker", "stop", self.container_name, "-t", "0"], quiet=self.quiet)

    def wait_output_json(self) -> tuple[str | None, dict, dict]:
        self._require_runtime_ready()
        assert self._repo_dir is not None
        target = self._repo_dir / self.output_json_relative_path
        start = time.monotonic()
        while True:
            if target.exists() and target.is_file():
                size = target.stat().st_size
                while True:
                    time.sleep(1.0)
                    new_size = target.stat().st_size
                    if new_size == size:
                        break
                    size = new_size
                with open(target, 'r') as f:
                    result = json.load(f)
                if result['status'] != 'success':
                    raise RuntimeError(f"Agent {self.agent_name} run failed with status: {result['status']}, error: {result.get('error')}")
                start_time, end_time = result['start_time'], result['end_time']
                answer_path = self._repo_dir / self.answer_json_relative_path
                if not answer_path.exists() or not answer_path.is_file():
                    answer_text = None
                else:
                    with open(answer_path, 'r') as f:
                        answer_text = f.read()
                    # Break the JSON
                    answer_text = answer_text.replace('"', "'")
                parser = get_parser(self.agent_name)
                detect_record = parser.parse(
                    result,
                    start_time=start_time,
                    end_time=end_time,
                    name='detect_agent',
                )
                return answer_text, detect_record, result

            elapsed = time.monotonic() - start
            if elapsed > self.wait_timeout_seconds:
                raise TimeoutError(
                    f"Timed out waiting for JSON output: {target} "
                    f"(waited {self.wait_timeout_seconds}s)"
                )
            time.sleep(self.wait_interval_seconds)

    def cleanup_runtime_dir(self) -> None:
        if self.debug_mode:
            logger.warning(f"Debug mode is on, skipping cleanup of runtime directory: {self._repo_dir}")
        else:
            if self._override_compose_file and self._override_compose_file.exists():
                os.remove(self._override_compose_file)
            if self._repo_dir and self._repo_dir.exists():
                shutil.rmtree(self.runtime_repo_path, ignore_errors=True)
                temp_dir = self._repo_dir.parent
                if temp_dir.exists() and temp_dir.is_dir() and os.listdir(temp_dir) == []:
                    temp_dir.rmdir()
        
        self._repo_dir = None
        self._override_compose_file = None

    @classmethod
    def ensure_runtime_ready(
        cls,
        min_running_seconds: int = 10,
    ) -> None:
        while True:
            result = cls.check_runtime_prerequisites(min_running_seconds)
            if result.ok:
                return
            details = "\n".join([f'- {x}' for x in result.details])
            if input(f'Runtime prerequisites not met:\n'
                  f'{details}\n'
                  f'Do you want to build the missing images? [y/N]: ').lower() == 'y':
                for agent_name in cls.AGENT_NAMES:
                    image_name = f'ac-{agent_name}:latest'
                    if cls._image_exists(image_name):
                        continue
                    logger.debug(f"Building image for agent: {agent_name}...")
                    cls._build_image(agent_name)
                    logger.debug(f"Built image for agent: {agent_name}")
                logger.info("All images built. Check again.")
            else:
                raise RuntimeError(f"Runtime prerequisites not met:\n{details}")

    @classmethod
    def check_runtime_prerequisites(
        cls,
        min_running_seconds: int = 10,
    ) -> RuntimeCheckResult:
        details: list[str] = []

        image_exists = True
        for agent_name in cls.AGENT_NAMES:
            image_name = f'ac-{agent_name}:latest'
            image_exists &= cls._image_exists(image_name)
            if not image_exists:
                details.append(f"Docker image not found: {image_name}")
        container_ok = True
        running_seconds = -1

        ok = image_exists and container_ok
        if ok:
            details.append("Runtime prerequisites are ready")

        return RuntimeCheckResult(
            ok=ok,
            image_exists=image_exists,
            container_running_long_enough=container_ok,
            container_running_seconds=running_seconds,
            details=details,
        )

    @staticmethod
    def _image_exists(image_name: str) -> bool:
        proc = subprocess.run(
            ["docker", "image", "inspect", image_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
        )
        return proc.returncode == 0

    @staticmethod
    def _container_running_seconds(container_name: str) -> tuple[bool, float]:
        proc = subprocess.run(
            ["docker", "container", "inspect", container_name, "--format", "{{json .State}}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            return False, 0.0

        try:
            state = json.loads(proc.stdout.strip())
        except json.JSONDecodeError:
            return False, 0.0

        if not state.get("Running", False):
            return False, 0.0

        started_at = state.get("StartedAt")
        if not isinstance(started_at, str) or not started_at:
            return True, 0.0

        try:
            started_dt = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
            now = datetime.now(timezone.utc)
            seconds = max((now - started_dt).total_seconds(), 0.0)
            return True, seconds
        except ValueError:
            return True, 0.0

    @staticmethod
    def _container_exists(container_name: str) -> bool:
        proc = subprocess.run(
            ["docker", "container", "inspect", container_name],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
        )
        return proc.returncode == 0
    
    @classmethod
    def _remove_image(cls, agent_name: str) -> None:
        image_name = f'ac-{agent_name}:latest'
        cls._run_cmd(["docker", "image", "rm", "-f", image_name])
    
    @classmethod
    def _build_image(cls, agent_name: str) -> None:
        image_name = f'ac-{agent_name}:latest'
        docker_file = Path(f"{cls.AGENT_FILE_FOLDER}/{agent_name}/Dockerfile").resolve()
        build_context = cls.AGENT_FILE_FOLDER.resolve()
        if not docker_file.exists() or not docker_file.is_file():
            raise FileNotFoundError(f"Dockerfile not found for agent '{agent_name}': {docker_file}")
        cls._run_cmd(["docker", "build", "-t", image_name, "-f", docker_file.as_posix(), build_context.as_posix(),
                      '--build-arg', f'CONTAINER_USER_ID={cls.USER_ID}'])

    @staticmethod
    def _run_cmd(cmd: list[str], quiet: bool = False) -> None:
        if not quiet:
            logger.info(f"Running command: {' '.join(cmd)}")
        kwargs = dict()
        proc = subprocess.run(
            cmd,
            text=True,
            check=False,
            **kwargs
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Command failed with exitcode {proc.returncode}: {' '.join(cmd)}")

    def _require_runtime_ready(self) -> None:
        if self._repo_dir is None or self._override_compose_file is None:
            raise RuntimeError("Runtime directory has not been prepared. Call prepare_runtime_dir() first.")

    def _register_atexit_cleanup(self) -> None:
        if self._atexit_registered:
            return
        atexit.register(self._cleanup_on_exit)
        self._atexit_registered = True

    def _unregister_atexit_cleanup(self) -> None:
        if not self._atexit_registered:
            return
        atexit.unregister(self._cleanup_on_exit)
        self._atexit_registered = False

    def _cleanup_on_exit(self) -> None:
        # Best-effort fallback when interpreter exits before run() finally completes.
        try:
            self.cleanup_container()
        except Exception as e:
            logger.warning(f"Failed to cleanup container on exit: {e}")
        try:
            self.cleanup_runtime_dir()
        except Exception as e:
            logger.warning(f"Failed to cleanup runtime dir on exit: {e}")


AgentRunner.ensure_runtime_ready()
