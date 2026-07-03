from __future__ import annotations
import abc
import base64
from datetime import datetime
from enum import Enum
import json
import os

from loguru import logger
from openai.types.chat.chat_completion import ChatCompletion
from termcolor import colored

from vepe.base import TIME_ZONE, Dictable, data_dir
from vepe.utils.error import handle_error
from vepe.utils.threads import run_tasks_with_threads
from vepe.workflow.workflow import Recorder


class LLMCost(Dictable):
    def __init__(
        self,
        model: str,
        prompt_tokens: int,
        completion_tokens: int,
        start_time: float | None = None,
        end_time: float | None = None,
    ) -> None:
        self.model = model
        self.prompt_tokens = prompt_tokens
        self.completion_tokens = completion_tokens
        self.start_time = start_time
        self.end_time = end_time

    def __add__(self, other: LLMCost) -> LLMCost:
        if self.model != other.model:
            raise ValueError("Cannot add LLMCost with different models")
        return LLMCost(
            model=self.model,
            prompt_tokens=self.prompt_tokens + other.prompt_tokens,
            completion_tokens=self.completion_tokens + other.completion_tokens,
            start_time=self.start_time,
            end_time=other.end_time,
        )

    @classmethod
    def from_dict(cls, data: dict) -> LLMCost:
        return LLMCost(
            model=data["model"],
            prompt_tokens=data["prompt_tokens"],
            completion_tokens=data["completion_tokens"],
            start_time=data.get("start_time"),
            end_time=data.get("end_time"),
        )

    def to_dict(self) -> dict:
        return {
            "model": self.model,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "start_time": self.start_time,
            "end_time": self.end_time,
        }

    @property
    def cost(self) -> float:
        model_name = self.model
        model_name = model_name.split('@')[0]
        model_name = Recorder.ALIAS.get(model_name, model_name)
        model_name = model_name[:model_name.index('_ft_')] if '_ft_' in model_name else model_name
        if model_name not in Recorder.LLM_PRICE_TABLE:
            raise ValueError(f"Unknown model: {model_name}")
        prompt_price, completion_price = Recorder.LLM_PRICE_TABLE[model_name]
        prompt_cost = self.prompt_tokens * prompt_price * Recorder.LLM_PRICE_UNIT
        completion_cost = (
            self.completion_tokens * completion_price * Recorder.LLM_PRICE_UNIT
        )
        return prompt_cost + completion_cost


class LLMCostRecorder(Dictable):
    class UsageRecord(Dictable):
        def __init__(
            self,
            name: str,
            start_time: float | None,
            end_time: float | None,
            calls: list[LLMCost] | None = None,
        ) -> None:
            self.name = name
            self.start_time = start_time
            self.end_time = end_time
            self.calls = calls if calls is not None else []

        @classmethod
        def from_dict(cls, data: dict) -> LLMCostRecorder.UsageRecord:
            return LLMCostRecorder.UsageRecord(
                name=data.get("name", "llm_call"),
                start_time=data.get("start_time"),
                end_time=data.get("end_time"),
                calls=[LLMCost.from_dict(it) for it in data['calls']],
            )

        def to_dict(self) -> dict:
            return {
                "name": self.name,
                "start_time": self.start_time,
                "end_time": self.end_time,
                "calls": [c.to_dict() for c in self.calls],
            }

        @property
        def total_cost(self) -> float:
            return sum(c.cost for c in self.calls)

    def __init__(self, records: list[UsageRecord] | None = None) -> None:
        self.records: list[LLMCostRecorder.UsageRecord] = records if records is not None else []

    def add(self, record: UsageRecord) -> None:
        self.records.append(record)

    def extend(self, records: list[UsageRecord]) -> None:
        self.records.extend(records)

    def add_usage_from_response(
        self,
        response: ChatCompletion,
        model: str,
        name: str,
        start_time: float | None = None,
        end_time: float | None = None,
    ) -> None:
        usage = response.usage
        assert usage is not None, "Response usage is None"
        cost = LLMCost(
            model=model,
            prompt_tokens=usage.prompt_tokens,
            completion_tokens=usage.completion_tokens,
            start_time=start_time,
            end_time=end_time,
        )
        self.add(
            LLMCostRecorder.UsageRecord(
                name=name,
                start_time=start_time,
                end_time=end_time,
                calls=[cost],
            )
        )

    @classmethod
    def from_dict(cls, data: dict) -> LLMCostRecorder:
        records: list[LLMCostRecorder.UsageRecord] = []
        if isinstance(data, dict) and isinstance(data.get("records"), list):
            records = [
                LLMCostRecorder.UsageRecord.from_dict(rec)
                for rec in data["records"]
                if isinstance(rec, dict)
            ]
            return LLMCostRecorder(records=records)
        else:
            # Old format
            records = [
                LLMCostRecorder.UsageRecord(
                    name="legacy_aggregated",
                    start_time=None,
                    end_time=None,
                    calls=[LLMCost.from_dict(cost_dict)],
                )
                for _model, cost_dict in data.items()
                if isinstance(cost_dict, dict)
            ]
            return LLMCostRecorder(records=records)

    def to_dict(self) -> dict:
        return {"records": [record.to_dict() for record in self.records]}
    
    @property
    def total_cost(self) -> float:
        return sum(record.total_cost for record in self.records)


class Process(abc.ABC):
    OPERATION_NAME: str | None = None  # Must be set in subclass
    RESULT_NAME: str | None = None  # Must be set in subclass
    FORMER_PROCESS: type[Process] | None = None  # Optional to be set in subclass

    class TaskFinished(Exception):
        pass

    class ProcessState(Enum):
        IGNORED = "ignored"
        SKIPPED = "skipped"
        SUCCESS = "success"
        FINISHED = "finished"
        ERROR = "error"
        RUNNING = "running"
        UNKNOWN = "unknown"
        
        @property
        def emoteicon(self) -> str:
            if self == Process.ProcessState.IGNORED:
                return colored("[--]", 'grey', attrs=['bold'])
            elif self == Process.ProcessState.SKIPPED:
                return colored("[>>]", 'blue', attrs=['bold'])
            elif self == Process.ProcessState.SUCCESS:
                return colored("[√]", 'green', attrs=['bold'])
            elif self == Process.ProcessState.FINISHED:
                return colored("[DONE]", 'green', attrs=['bold'])
            elif self == Process.ProcessState.ERROR:
                return colored("[X]", 'red', attrs=['bold'])
            elif self == Process.ProcessState.RUNNING:
                return colored("[~]", 'magenta', attrs=['bold'])
            else:
                return colored("[?]", 'yellow', attrs=['bold'])

    def __init__(self, tid: int):
        self.tid = tid
        self.llm_recorder: LLMCostRecorder = LLMCostRecorder()
        self._reset()

    def _reset(self) -> None:
        self.llm_recorder = LLMCostRecorder()

    def run(self, task_id: str) -> Process.ProcessState:
        self._reset()
        state = Process.ProcessState.UNKNOWN
        try:
            if self._validate_finished(task_id):
                state = Process.ProcessState.IGNORED
            elif self._validate_result(task_id):
                state = Process.ProcessState.SKIPPED
            elif (
                not self._validate_input(task_id)
                or self._check_error(task_id)
            ):
                state = Process.ProcessState.IGNORED
            else:
                logger.success(f'[process] Start {self.__class__.__name__}: {task_id}')
                with open(os.path.join(data_dir, 'running_process', f'thread_{self.tid}.txt'), 'w') as f:
                    running_log = ProcessLog(
                        process_name=self.OPERATION_NAME if self.OPERATION_NAME is not None else "unknown",
                        state=Process.ProcessState.RUNNING,
                        start_datetime=datetime.now(tz=TIME_ZONE),
                        end_datetime=datetime.now(tz=TIME_ZONE),
                        llm_cost=self.llm_recorder
                    )
                    f.write(running_log.to_csv_line())
                    f.write(f"{task_id}\n")
                self._run(task_id)
                state = Process.ProcessState.SUCCESS
        except Process.TaskFinished:
            state = Process.ProcessState.FINISHED
        except Exception as e:
            self._handle_error(task_id, e)
            state = Process.ProcessState.ERROR
        finally:
            self._finalize(task_id)
            return state

    @abc.abstractmethod
    def _run(self, task_id: str) -> None:
        pass

    # Options to override
    @classmethod
    def _validate_input(cls, task_id: str) -> bool:
        if cls.FORMER_PROCESS is None:
            return True
        else:
            return cls.FORMER_PROCESS._validate_result(task_id)

    @classmethod
    def _check_error(cls, task_id: str) -> bool:
        assert cls.OPERATION_NAME is not None, "OPERATION_NAME must be set"
        path = os.path.join(data_dir, "errors", cls.OPERATION_NAME, f"{task_id}.txt")
        return os.path.isfile(path)

    # Optional to override
    @classmethod
    def _validate_finished(cls, task_id: str) -> bool:
        return False

    # Optional to override
    @classmethod
    def _validate_result(cls, task_id: str) -> bool:
        assert cls.RESULT_NAME is not None, "RESULT_NAME must be set"
        path = os.path.join(data_dir, cls.RESULT_NAME, f"{task_id}.json")
        return os.path.isfile(path)

    # Optional to override
    def _handle_error(self, task_id: str, e: Exception) -> None:
        assert self.OPERATION_NAME is not None, "OPERATION_NAME must be set"
        handle_error(e, self.OPERATION_NAME, task_id)

    # Optional to override
    def _finalize(self, task_id: str) -> None:
        pass


class ProcessLog:
    def __init__(self, process_name: str, state: Process.ProcessState,
                 start_datetime: datetime, end_datetime: datetime, llm_cost: LLMCostRecorder) -> None:
        self.process_name = process_name
        self.state = state
        self.start_datetime = start_datetime
        self.end_datetime = end_datetime
        self.llm_cost = llm_cost
    
    @classmethod
    def csv_header(cls) -> str:
        return "process,state,start_datetime,end_datetime,llm_cost_json\n"
    
    @classmethod
    def from_csv_line(cls, line: str) -> ProcessLog:
        parts = line.strip().split(",")
        process_name = parts[0]
        state = Process.ProcessState(parts[1])
        start_datetime = datetime.strptime(parts[2], "%Y-%m-%d_%H:%M:%S.%f").replace(tzinfo=TIME_ZONE)
        end_datetime = datetime.strptime(parts[3], "%Y-%m-%d_%H:%M:%S.%f").replace(tzinfo=TIME_ZONE)
        llm_cost = LLMCostRecorder.from_dict(json.loads(base64.b64decode(parts[4])))
        return ProcessLog(process_name, state, start_datetime, end_datetime, llm_cost)
    
    def to_csv_line(self) -> str:
        llm_cost_b64 = base64.b64encode(json.dumps(self.llm_cost.to_dict()).encode()).decode()
        return f"{self.process_name},{self.state.value},{self.start_datetime.strftime('%Y-%m-%d_%H:%M:%S.%f')},{self.end_datetime.strftime('%Y-%m-%d_%H:%M:%S.%f')},{llm_cost_b64}\n"
    
    @property
    def time_cost(self) -> float:
        return (self.end_datetime - self.start_datetime).total_seconds()
    
    def summary(self) -> str:
        ret = f'{self.process_name}{self.state.emoteicon}'
        if self.state in (Process.ProcessState.SUCCESS, Process.ProcessState.ERROR, Process.ProcessState.FINISHED):
            ret += f'({self.time_cost:.2f}s, {self.llm_cost.total_cost*1e3:.2f}m$)'
        elif self.state == Process.ProcessState.RUNNING:
            ret += f'({(datetime.now(tz=TIME_ZONE).replace(tzinfo=TIME_ZONE) - self.start_datetime).total_seconds():.2f}s, {self.llm_cost.total_cost*1e3:.2f}m$)'
        return ret
    
def run_processes(
    process_classes: list[type[Process]], cve_list: list[str],
    n_threads: int = 8
) -> None:
    log_folder = os.path.join(data_dir, "process_log")
    running_folder =  os.path.join(data_dir, "running_process")
    os.makedirs(log_folder, exist_ok=True)
    os.makedirs(running_folder, exist_ok=True)

    def worker(tid: int, cve_id: str):
        it = 0
        # while True:
        task_id = f'{cve_id}_{it}'
        log_file = os.path.join(log_folder, f"{task_id}.csv")
        if not os.path.isfile(log_file):
            with open(log_file, "w") as f:
                f.write(ProcessLog.csv_header())

        for process_cls in process_classes:
            process = process_cls(tid)
            start_dt = datetime.now(tz=TIME_ZONE)
            state = process.run(task_id)
            end_dt = datetime.now(tz=TIME_ZONE)
            # This is not strictly thread-safe, some lines may be mixed up. But it's acceptable for our use case.
            assert process.llm_recorder is not None, "LLM recorder should not be None"
            log = ProcessLog(
                process_name=process.OPERATION_NAME if process.OPERATION_NAME is not None else "unknown",
                state=state,
                start_datetime=start_dt,
                end_datetime=end_dt,
                llm_cost=process.llm_recorder
            )
            with open(log_file, "a") as f:
                f.write(log.to_csv_line())
            if state in [Process.ProcessState.SKIPPED, Process.ProcessState.SUCCESS]:
                pass
            elif state in [Process.ProcessState.IGNORED, Process.ProcessState.ERROR, Process.ProcessState.FINISHED]:
                return
            else:
                raise RuntimeError(
                    f"Unexpected process state for CVE {task_id}: {state}"
                )
            # it += 1

    def error_handler(tid: int, task_id: str, e: Exception):
        handle_error(e, "run_processes", task_id)

    run_tasks_with_threads(
        cve_list,
        worker,
        max_workers=n_threads,
        error_handler=error_handler,
    )


# class Demo(Process):
#     OPERATION_NAME = ...
#     RESULT_NAME = ...

#     def _run(self, task_id: str) -> None:
#         ...

#     def _validate_input(self, task_id: str) -> bool:
#         ...

#     def _check_error(self, task_id: str) -> bool:
#         ...

#     def _validate_result(self, task_id: str) -> bool:
#         ...

#     def _handle_error(self, task_id: str, e: Exception) -> None:
#         ...

#     def _finalize(self, task_id: str) -> None:
#         ...
