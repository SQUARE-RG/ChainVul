from __future__ import annotations
import time
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Thread
import traceback
from typing import Callable

# from api_proxy import start_proxy_in_background


RUN_CONFIG_PATH = Path("/workspace/agent_run_config.json")
OUTPUT_JSON_PATH = Path("/workspace/agent_final_result.json")
UTC_PLUS_8 = timezone(timedelta(hours=8))


def run_command(command: str) -> tuple[int, str, str]:
    # Stream child process output to console in real time while keeping full logs.
    proc = subprocess.Popen(
        command,
        shell=True,
        executable="/bin/bash",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )

    stdout_chunks: list[str] = []
    stderr_chunks: list[str] = []

    def _forward_stream(stream, chunks: list[str], target) -> None:
        if stream is None:
            return
        try:
            for line in stream:
                chunks.append(line)
                print(line, end="", file=target, flush=True)
        finally:
            stream.close()

    stdout_thread = Thread(
        target=_forward_stream,
        args=(proc.stdout, stdout_chunks, sys.stdout),
        daemon=True,
    )
    stderr_thread = Thread(
        target=_forward_stream,
        args=(proc.stderr, stderr_chunks, sys.stderr),
        daemon=True,
    )

    stdout_thread.start()
    stderr_thread.start()
    proc.wait()
    stdout_thread.join()
    stderr_thread.join()

    return proc.returncode, "".join(stdout_chunks), "".join(stderr_chunks)


def run_agent(agent_name: str, command_constructor: Callable[[dict], str], trajectory_collector: Callable[[], dict]) -> dict:

    run_config = json.loads(RUN_CONFIG_PATH.read_text(encoding="utf-8"))
    os.remove(RUN_CONFIG_PATH)
    command = command_constructor(run_config)

    stdout_text = ""
    stderr_text = ""
    exit_code = None
    print(f'[RUNNER] Starting command: {command}')
    start_time = datetime.now(UTC_PLUS_8).isoformat()
    try:
        exit_code, stdout_text, stderr_text = run_command(command)
    except Exception as exc:
        stderr_text = f"{type(exc).__name__}: {exc}"
    end_time = datetime.now(UTC_PLUS_8).isoformat()
    print(f'[RUNNER] Finished with exit code {exit_code}')


    status = "success"
    error = None
    
    if exit_code != 0:
        status = "error_non_zero_exit_code"
        error = f"Command \"{command}\" exited with non-zero exit code: {exit_code}"
    
    try:
        trajectory = trajectory_collector()
    except Exception as exc:
        trajectory = None
        status = "error_failed_to_collect_trajectory"
        error = (f"{type(exc).__name__}: {exc}\n"
                 f"{traceback.format_exc()}")

    payload = {
        "status": status,
        "agent_name": agent_name,
        "start_time": start_time,
        "end_time": end_time,
        "command": command,
        "exit_code": exit_code,
        "stdout": stdout_text,
        "stderr": stderr_text,
        "data": trajectory,
        "error": error,
    }

    OUTPUT_JSON_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_JSON_PATH.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return payload
