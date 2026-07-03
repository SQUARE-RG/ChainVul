from __future__ import annotations
import abc
import json
import os
import re
import time
import traceback
from datetime import datetime
from typing import Any, Callable

from loguru import logger
from openai.types.chat import ChatCompletion
from typing_extensions import Self

from dotenv import load_dotenv
# from langfuse import observe
# from langfuse.openai import openai
import openai
import networkx as nx

from vepe.base import TIME_ZONE, Dictable, Structured, log_dir
from vepe.utils.schema import check_schema

load_dotenv()
# openai.api_key = os.environ["OPENAI_API_KEY"]
# openai.base_url = os.environ["OPENAI_BASE_URL"]


def build_chat_completion_kwargs(model_name: str, messages: list[dict[str, str]]) -> dict[str, Any]:
    """
    Build chat completion kwargs with DeepSeek-specific thinking-mode adaptation.

    Naming rule:
    - "*-thinking" suffix means thinking enabled with max effort.
    - otherwise thinking is explicitly disabled.
    """
    req_model = model_name
    extra: dict[str, Any] = {}

    if model_name.lower().startswith('deepseek-'):
        assert model_name not in ['deepseek-chat', 'deepseek-reasoner'], (
            'The model name "deepseek-chat" or "deepseek-reasoner" are ambiguous. '
            'Please specify the full model name.'
        )
        thinking_suffix = '-thinking'
        if model_name.lower().endswith(thinking_suffix):
            req_model = model_name[:-len(thinking_suffix)]
            extra = {
                'thinking': {'type': 'enabled'},
                'reasoning_effort': 'max',
                'output_config': {'effort': 'max'},
            }
        else:
            extra = {
                'thinking': {'type': 'disabled'},
            }

    return {
        'model': req_model,
        'messages': messages,
        **extra,
    }


class TimeCostRecord:
    def __init__(self, total: float, **details: float):
        self.total = total
        self.details = details

    @classmethod
    def from_dict(cls, data: dict) -> Self:
        return TimeCostRecord(total=data['total'], **data['details'])

    def to_dict(self) -> dict:
        return {
            'total': self.total,
            'details': self.details
        }


class LLMCostRecord:
    def __init__(self, model: str,
                 prompt_tokens: int, completion_tokens: int,
                 prompt_price: float, completion_price: float):
        self.model = model
        self.prompt_tokens = prompt_tokens
        self.completion_tokens = completion_tokens
        self.prompt_price = prompt_price
        self.completion_price = completion_price

    @property
    def total_cost(self) -> float:
        return self.prompt_price * self.prompt_tokens + self.completion_price * self.completion_tokens

    @classmethod
    def from_dict(cls, data: dict) -> Self:
        return LLMCostRecord(
            model=data['model'],
            prompt_tokens=data['prompt_tokens'],
            completion_tokens=data['completion_tokens'],
            prompt_price=data['prompt_price'],
            completion_price=data['completion_price']
        )

    def to_dict(self) -> dict:
        return {
            'model': self.model,
            'prompt_tokens': self.prompt_tokens,
            'completion_tokens': self.completion_tokens,
            'prompt_price': self.prompt_price,
            'completion_price': self.completion_price,
            'total_cost': self.total_cost
        }


class Record:
    def __init__(self, time_cost: TimeCostRecord, llm_cost: LLMCostRecord, error: str | None):
        self.time_cost = time_cost
        self.llm_cost = llm_cost
        self.error = error

    @classmethod
    def from_dict(cls, data: dict) -> Self:
        return Record(
            time_cost=TimeCostRecord.from_dict(data['time_cost']),
            llm_cost=LLMCostRecord.from_dict(data['llm_cost']),
            error=data['error']
        )

    def to_dict(self) -> dict:
        return {
            'time_cost': self.time_cost.to_dict(),
            'llm_cost': self.llm_cost.to_dict(),
            'error': self.error
        }


class Recorder:
    LLM_PRICE_UNIT = 10 ** -6
    
    ALIAS = {
        'gpt-5.2': 'gpt-5.2-2025-12-11',
        'gpt-5-nano': 'gpt-5-nano-2025-08-07',
        'openai/gpt-5.2-codex-20260114': 'gpt-5.2-codex',
        'gpt-5.2-codex-global': 'gpt-5.2-codex',
        'gpt-5.2-codex-2026-01-14': 'gpt-5.2-codex',
        'deepseek-chat': 'DeepSeek-V3.2',
        'deepseek-reasoner': 'DeepSeek-V3.2-thinking',
        'gpt-5.3-codex-2026-02-24': 'gpt-5.3-codex'
    }
    
    LLM_PRICE_TABLE = {
        '': (0.0, 0.0),
        'Qwen3-8B': (0, 0),
        'gpt-4o-mini-2024-07-18': (0.15, 0.6),
        'gpt-4.1-2025-04-14': (2, 8),
        'gpt-5-nano-2025-08-07': (0.05, 0.4),
        'gpt-5-mini': (0.25, 2),
        'gpt-5-mini-2025-08-07': (0.25, 2),
        'gpt-5.4-mini': (0.75, 4.5),
        'gpt-5-2025-08-07': (1.25, 10),
        'gpt-5.2-2025-12-11': (1.75, 14),
        'gpt-5.2-codex': (1.75, 14),
        'gpt-5.3-codex': (1.75, 14),
        'gpt-5.3-codex-spark': (1.75, 14),
        'gpt-5.4': (2.5, 15),
        'gpt-5.5': (5, 30),
        'DeepSeek-V3.2': (2.0, 3.0),
        'DeepSeek-V3.2-thinking': (2.0, 3.0),
        'claude-haiku-4-5-20251001': (1, 5),
        'claude-sonnet-4-6': (3, 15),
        'claude-sonnet-4-6-thinking': (3, 15),
        'DeepSeek-V4-Flash-thinking': (1.0, 2.0),
        'DeepSeek-V4-Flash': (1.0, 2.0),
        'deepseek-v4-flash': (1.0, 2.0),
        'Qwen/Qwen3.5-27B': (0.6, 1.8),
        'Qwen_-_Qwen3.5-27B': (0.6, 1.8),
        'Qwen_-_Qwen3.5-35B-A3B': (0.4, 3.2),
        'qwen3.6-35b-a3b': (1.8, 10.8),
        'qwen3.6-flash': (1.2, 7.2),
        'qwen3.5-27b': (0.6, 4.8),
        'qwen3.5-35b-a3b': (0.4, 3.2),
    }

    def __init__(self, model: str):
        self.start_time = time.time()
        self.stage_start_time = self.start_time
        self.stages = dict()
        assert model in self.LLM_PRICE_TABLE, f"Model {model} not in price table."
        prompt_price, completion_price = self.LLM_PRICE_TABLE[model]
        self.llm_cost = LLMCostRecord(
            model=model,
            prompt_tokens=0, completion_tokens=0,
            prompt_price=prompt_price * self.LLM_PRICE_UNIT,
            completion_price=completion_price * self.LLM_PRICE_UNIT
        )

    def stage_finish(self, stage_name: str):
        end_time = time.time()
        assert stage_name not in self.stages, f"Stage {stage_name} already finished."
        self.stages[stage_name] = end_time - self.stage_start_time
        self.stage_start_time = end_time

    def update_llm_cost(self, prompt_tokens: int, completion_tokens: int):
        self.llm_cost.prompt_tokens += prompt_tokens
        self.llm_cost.completion_tokens += completion_tokens

    def finish(self, error: Exception | str | None = None) -> Record:
        finish_time = time.time()
        time_cost = TimeCostRecord(finish_time - self.start_time, **self.stages)
        if error is not None:
            error_stack = ''.join(traceback.format_exception(error))
            logger.error(f'Error occurred in workflow: {error}\n'
                         f'{error_stack}')
            error_msg = f'{error}\n{error_stack}'
        else:
            error_msg = None
        return Record(
            time_cost=time_cost, llm_cost=self.llm_cost,
            error=error_msg
        )


class ProcessRecord(Dictable):
    def __init__(self, records: list[Record], dt: datetime):
        self.records = records
        self.time = dt

    @classmethod
    def new(cls) -> Self:
        return cls([], datetime.now(tz=TIME_ZONE))

    def add_record(self, record: Record):
        self.records.append(record)

    @classmethod
    def from_dict(cls, data: dict) -> Self:
        return cls(
            records=[Record.from_dict(r) for r in data['records']],
            dt=datetime.fromisoformat(data['time'])
        )

    def to_dict(self) -> dict:
        return {
            'records': [record.to_dict() for record in self.records],
            'time': self.time.isoformat(),
        }

    @property
    def time_cost(self) -> float:
        return sum(record.time_cost.total for record in self.records)

    @property
    def llm_cost(self) -> float:
        return sum(record.llm_cost.total_cost for record in self.records)


class FullProcessRecord(Dictable):
    def __init__(self, process_record: ProcessRecord,
                 processor_dict: dict, checker_dict: dict,
                 start_node: str, start_data: Dictable,
                 end_node: str, end_data: Dictable):
        self.process_record = process_record
        self.processor_dict = processor_dict
        self.checker_dict = checker_dict
        self.start_node = start_node
        self.start_data = start_data
        self.end_node = end_node
        self.end_data = end_data

    @classmethod
    def from_dict(cls, data: dict) -> Self:
        return cls(
            process_record=ProcessRecord.from_dict(data['process_record']),
            processor_dict=data['processor_dict'],
            checker_dict=data['checker_dict'],
            start_node=data['start_node'],
            start_data=data['start_data'],
            end_node=data['end_node'],
            end_data=data['end_data'],
        )

    def to_dict(self) -> dict:
        return {
            'process_record': self.process_record.to_dict(),
            'processor_dict': self.processor_dict,
            'checker_dict': self.checker_dict,
            'start_node': self.start_node,
            'start_data': self.start_data.to_dict(),
            'end_node': self.end_node,
            'end_data': self.end_data.to_dict() if self.end_data is not None else None,
        }

    def print(self):
        u, v, x, y = self.start_node, self.end_node, self.start_data, self.end_data
        print(f'[{u}: {x.to_dict()}] '
              f'--({self.processor_dict["class_name"]}, {self.checker_dict["class_name"]})-> '
              f'[{v}: {y.to_dict() if y is not None else None}]')


class Processor(Dictable):
    INPUT_TYPE: type[Dictable]
    OUTPUT_TYPE: type[Dictable]

    def __init__(self):
        self._get_env: Callable = None

    # If you override __init__(), override this method too.
    def param_dict(self) -> dict:
        return dict()

    @property
    def env(self) -> Env:
        return self._get_env()

    def set_env_getter(self, getter: Callable):
        self._get_env = getter

    @abc.abstractmethod
    def process(self, x: Dictable) -> tuple[Dictable | None, ProcessRecord]:
        pass

    @classmethod
    def from_dict(cls, data: dict) -> Self:
        raise NotImplementedError('Processors are not supposed to be loaded from dict.')

    def to_dict(self) -> dict:
        return {
            'class_name': self.__class__.__name__,
            'params': self.param_dict()
        }


class Checker(Dictable):
    @abc.abstractmethod
    def check(self, x: Dictable) -> bool:
        pass

    @abc.abstractmethod
    def param_dict(self) -> dict:
        pass

    @classmethod
    def from_dict(cls, data: dict) -> Self:
        raise NotImplementedError('Checkers are not supposed to be loaded from dict.')

    def to_dict(self) -> dict:
        return {
            'class_name': self.__class__.__name__,
            'params': self.param_dict()
        }


class AlwaysTrueChecker(Checker):
    def check(self, x: Dictable) -> bool:
        return True

    def param_dict(self) -> dict:
        return dict()


class ReversedChecker(Checker):
    def __init__(self, inner: Checker):
        self.inner = inner

    def check(self, x: Dictable) -> bool:
        return not self.inner.check(x)

    def param_dict(self) -> dict:
        return {
            'inner_checker': self.inner.to_dict()
        }


class EmptyProcessor(Processor):
    def process(self, x: Dictable) -> tuple[Dictable | None, ProcessRecord]:
        process_record = ProcessRecord.new()
        return x, process_record


class SafeProcessor(Processor, abc.ABC):
    def process(self, x: Dictable) -> tuple[Dictable | None, ProcessRecord]:
        y = None
        process_record = ProcessRecord.new()
        recorder = Recorder('')
        try:
            y = self.run(x)
        except Exception as e:
            process_record.add_record(recorder.finish(e))
        else:
            process_record.add_record(recorder.finish())
        return y, process_record

    @abc.abstractmethod
    def run(self, x: Dictable) -> Dictable:
        pass


class LLMConfig(Dictable):
    def __init__(self, model_name: str, config: dict[str, Any]):
        self.model_name = model_name
        self.config = config

    @classmethod
    def from_dict(cls, data: dict) -> Self:
        return cls(
            model_name=data['model_name'],
            config=data['config']
        )

    def to_dict(self) -> dict:
        return {
            'model_name': self.model_name,
            'config': self.config
        }

    @classmethod
    def log(cls, log: LLMLog):
        with open(os.path.join(log_dir, 'llm',
                               f'{datetime.now(tz=TIME_ZONE).strftime("%Y%m%d_%H%M%S")}.json'), 'w') as f:
            json.dump(log.to_dict(), f, indent=4)

    def request(self, messages: list[dict]) -> ChatCompletion:
        dt = datetime.now(tz=TIME_ZONE)
        start_time = time.time()
        completion: ChatCompletion = openai.chat.completions.create(
            **build_chat_completion_kwargs(model_name=self.model_name, messages=messages),
        )
        time_used = time.time() - start_time
        self.log(LLMLog(self, dt, messages, completion.choices[0].message.content,
                        time_used, completion.usage.prompt_tokens, completion.usage.completion_tokens))
        return completion


class LLMLog(Dictable):
    def __init__(self, llm_config: LLMConfig, datetime_: datetime,
                 messages: list[dict], response: str,
                 time_used: float, prompt_tokens: int, completion_tokens: int):
        self.llm_config = llm_config
        self.datetime = datetime_
        self.messages = messages
        self.response = response
        self.time_used = time_used
        self.prompt_tokens = prompt_tokens
        self.completion_tokens = completion_tokens

    @classmethod
    def from_dict(cls, data: dict) -> Self:
        return cls(
            llm_config=LLMConfig.from_dict(data['llm_config']),
            datetime_=datetime.fromisoformat(data['datetime']),
            messages=data['messages'],
            response=data['response'],
            time_used=data['time_used'],
            prompt_tokens=data['prompt_tokens'],
            completion_tokens=data['completion_tokens'],
        )

    def to_dict(self) -> dict:
        return {
            'llm_config': self.llm_config.to_dict(),
            'datetime': self.datetime.isoformat(),
            'messages': self.messages,
            'response': self.response,
            'time_used': self.time_used,
            'prompt_tokens': self.prompt_tokens,
            'completion_tokens': self.completion_tokens,
        }


class LLMProcessor(Processor, abc.ABC):
    ANSWER_TYPE: type[ParseableDictable] | type[list[ParseableDictable]]

    def __init__(self, model_name: str, retry_count: int = 3):
        super().__init__()
        self.model_name = model_name
        self.llm_config = LLMConfig(model_name, dict())
        self.retry_count = retry_count

    def param_dict(self) -> dict:
        return {
            'model_name': self.model_name,
            'retry_count': self.retry_count
        }

    @classmethod
    @abc.abstractmethod
    def construct_prompt(cls, x: Dictable) -> str:
        pass

    class InvalidAnswerError(Exception):
        pass

    @classmethod
    def parse_response(cls, resp: str) -> Structured:  # Or raise InvalidAnswerError
        pattern = re.compile(r'```(\S*)')
        results = list(pattern.finditer(resp))
        to_check = []
        for i in range(0, len(results), 2):
            if len(results) > i + 1:
                start = results[i]
                end = results[i + 1]
                lang = start[1]
                to_check.append((lang, resp[start.end():end.start()]))
        to_check.sort(key=lambda x: {'json': 0, '': 1}.get(x[0], 2))
        to_check = [m[1] for m in to_check]
        if len(results) == 0:
            to_check.append(resp)

        data_list = []
        error_list = []
        for ans in to_check:
            try:
                data_list.append(json.loads(ans))
            except json.JSONDecodeError as e:
                error_list.append(e)
        if len(data_list) == 0:
            raise cls.InvalidAnswerError(f'No valid JSON found. Errors: {error_list}, \n'
                                         f'text: {resp}')
        elif len(data_list) > 1:
            raise cls.InvalidAnswerError(f'Multiple JSON objects found: data={data_list}, errors={error_list}')
        return cls.parse_response_data(data_list[0])

    @classmethod
    def parse_response_data(cls, data: dict | list) -> Structured:
        if cls.ANSWER_TYPE.__name__ == 'list':
            return [cls.ANSWER_TYPE.__args__[0].parse(d) for d in data]  # type: ignore
        else:
            return cls.ANSWER_TYPE.parse(data)

    # @observe()
    def process(self, x: Dictable) -> tuple[Dictable | None, ProcessRecord]:  # If return None, means fatal error
        y = None
        process_record = ProcessRecord.new()
        recorder = Recorder(self.model_name)
        try:
            prompt = self.construct_prompt(x)
            for n_attempt in range(self.retry_count):
                logger.debug(f'[LLM] Requesting LLM (prompt: {len(prompt)} chars), please wait.')
                messages = [{"role": "user", "content": prompt}]
                completion = self.llm_config.request(messages)
                recorder.update_llm_cost(completion.usage.prompt_tokens, completion.usage.completion_tokens)
                resp = completion.choices[0].message.content
                try:
                    response = self.parse_response(resp)
                except self.InvalidAnswerError as e:
                    process_record.add_record(recorder.finish(e))
                    recorder = Recorder(self.model_name)
                    continue
                y = self.finalize(x, response)
                break
        except Exception as e:
            process_record.add_record(recorder.finish(e))
        else:
            if y is None:
                process_record.add_record(recorder.finish(
                    RuntimeError(f'Failed to get valid response after {self.retry_count} attempts.')
                ))
            else:
                process_record.add_record(recorder.finish())
        return y, process_record

    def finalize(self, x: Dictable, response: Structured) -> Structured:
        return response


class ParseableDictable(Dictable, abc.ABC):
    JSON_SCHEMA_NAME: str = None  # override in subclass

    @classmethod
    def parse(cls, data: dict | list) -> Self:
        errors = check_schema(cls.JSON_SCHEMA_NAME, data)
        if errors:
            raise LLMProcessor.InvalidAnswerError(f'Invalid JSON format: {errors}')
        cls.validate_dict(data)
        ret = cls.from_dict(data)
        ret.validate_self()
        return ret

    @classmethod
    def validate_dict(cls, data) -> None:  # or raise InvalidAnswerError
        pass

    def validate_self(self) -> None:  # or raise InvalidAnswerError
        pass


class WorkflowLog(Dictable):
    def __init__(self, workflow_dict: dict, records: list[FullProcessRecord]):
        self.workflow_dict = workflow_dict
        self.records = records

    @classmethod
    def from_dict(cls, data: dict) -> WorkflowLog:
        return cls(
            workflow_dict=data['workflow_dict'],
            records=[FullProcessRecord.from_dict(r) for r in data['records']]
        )

    def to_dict(self) -> dict:
        return {
            'workflow_dict': self.workflow_dict,
            'records': [r.to_dict() for r in self.records]
        }


class Env(Dictable, abc.ABC):
    pass


class Workflow(Dictable):
    def __init__(self):
        self.nodes: dict[str, type[Structured]] = dict()
        self.edges: dict[int, tuple[Processor, Checker]] = dict()
        self.graph: nx.DiGraph = nx.DiGraph()
        self.env: Env | None = None

    def to_dict(self) -> dict:
        return {
            'nodes': {name: t.__name__ for name, t in self.nodes.items()},
            'edges': {
                idx: {
                    'processor': proc.to_dict(),
                    'checker': checker.to_dict()
                }
                for idx, (proc, checker) in self.edges.items()
            },
            'graph': nx.node_link_data(self.graph),
            'env': self.env.to_dict() if self.env is not None else None,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Workflow:
        raise NotImplementedError('Workflows are not supposed to be loaded from dict.')

    def get_env(self) -> Dictable:
        return self.env

    def add_node(self, name: str, data_type: type[Structured]):
        self.nodes[name] = data_type
        self.graph.add_node(name)

    def add_edge(self, from_node: str, to_node: str, processor: Processor, checker: Checker):
        new_id = max(self.edges.keys()) + 1 if len(self.edges.keys()) > 0 else 1
        self.edges[new_id] = (processor, checker)
        self.graph.add_edge(from_node, to_node, edge_id=new_id)
        processor.set_env_getter(self.get_env)

    class StopFlow(Exception):
        pass

    def check_type(self, node_name: str, obj):
        t = self.nodes[node_name]
        if not (
                all([isinstance(xx, expected_type.__args__[0]) for xx in x])  # type: ignore
                if t.__name__ == 'list'
                else isinstance(obj, t)
        ):
            raise TypeError(f"Data type mismatch for node {node_name}: expected {t}, got {type(obj)}.")

    def step(self, node_name: str, x: Structured) -> tuple[Dictable | None, str, FullProcessRecord]:
        if node_name not in self.nodes:
            raise ValueError(f"Node {node_name} not found in workflow.")
        self.check_type(node_name, x)
        candidate_edges = list(self.graph.out_edges(node_name, data=True))
        candidate_processors = [self.edges[edge_data['edge_id']] for _, _, edge_data in candidate_edges]
        check_results = [checker.check(x) for proc, checker in candidate_processors]
        available_processors = [(edge, proc, checker)
                                for edge, (proc, checker), check in
                                zip(candidate_edges, candidate_processors, check_results)
                                if check]
        if len(available_processors) == 0:
            raise self.StopFlow()
        elif len(available_processors) > 1:
            raise ValueError(f"Multiple available processors for node {node_name}.")
        (u, v, proc_id), processor, checker = available_processors[0]
        logger.debug(f'[Workflow] Step: '
                     f'[{u}: {self.nodes[u].__name__}] '
                     f'--({processor.__class__.__name__}, {checker.__class__.__name__})-> '
                     f'[{v}: {self.nodes[v].__name__}]')
        y, pr = processor.process(x)
        fpr = FullProcessRecord(pr, processor.to_dict(), checker.to_dict(), u, x, v, y)
        fpr.print()
        self.check_type(v, y)
        return y, v, fpr

    @classmethod
    def log(cls, workflow_log: WorkflowLog):
        log_path = os.path.join(log_dir, 'workflow', f'{datetime.now(tz=TIME_ZONE).strftime("%Y%m%d_%H%M%S")}.json')
        with open(log_path, 'w') as f:
            json.dump(workflow_log.to_dict(), f, indent=4)

    def run(self, node_name: str, x: Dictable) \
            -> tuple[Dictable, list[FullProcessRecord]]:  # return None, xxx means fatal error
        assert self.env is not None, f'Environment not set.'
        workflow_dict = self.to_dict()
        fpr_list = []
        while True:
            try:
                x, node_name, fpr = self.step(node_name, x)
                fpr_list.append(fpr)
            except self.StopFlow:
                break
        logger.info(f'Workflow finished '
                    f'in {sum([fpr.process_record.time_cost for fpr in fpr_list]):.2f}s, '
                    f'cost ${sum([fpr.process_record.llm_cost for fpr in fpr_list]):.3f}.')
        self.log(WorkflowLog(workflow_dict, fpr_list))
        return x, fpr_list
