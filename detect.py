from __future__ import annotations
import os
import json
import random
import shutil
import subprocess
import tempfile
from pathlib import Path
from loguru import logger

from common import EVALUATED_SYSTEMS
from get_context import GetContext
from step1 import VEN, _invoke_llm, build_chat_completion_kwargs, decode_json, init_openai_client
from step2 import CodeZone, auto_locate_ven
from vepe.process import LLMCostRecorder, Process
from vepe.base import data_dir
from vepe.processor.base import VulnerabilityInfo

from vepe.agent_containers.runner import AgentRunner


FEW_SHOT_SPECIFIED_CVE_IDS = {
    'a': [
        "CVE-2017-11704",
        "CVE-2017-9454",
        "CVE-2018-14469",
        "CVE-2019-13295",
        "CVE-2019-15692",
    ]
}

MODEL_TO_PROVIDER = {
    'gpt-5.5': {
        'msa': 'openai',
        'opencode': 'deepseek',
    },
    'DeepSeek-V4-Flash-thinking': {
        'msa': 'openai',
        'opencode': 'deepseek',
    },
    'DeepSeek-V4-Flash': {
        'msa': 'openai',
        'opencode': 'deepseek',
    },
}

def construct_runtime_repo(task_id: str, vuln_or_fixed: str, code_area: str) -> tuple[str, str]:
    cve_id, _ = task_id.split('_')
    vi = VulnerabilityInfo.load_data(cve_id)
    src_repo_path = vi.frozen_repo.get_path(vuln_or_fixed)
    if src_repo_path is None:
        raise FileNotFoundError(f'Failed to locate source repository for {task_id} ({vuln_or_fixed})')

    src_repo = Path(src_repo_path).resolve()
    if not src_repo.exists() or not src_repo.is_dir():
        raise FileNotFoundError(f'Repository path does not exist: {src_repo}')

    temp_root_dir = (Path(tempfile.gettempdir()) / 'agent-runner').resolve()
    temp_root_dir.mkdir(parents=True, exist_ok=True)
    temp_dir = Path(tempfile.mkdtemp(dir=str(temp_root_dir)))

    copied_repo_dir = temp_dir / 'repo'
    if code_area == 'all':
        shutil.copytree(src_repo, copied_repo_dir)

        proc = subprocess.run(
            ['chmod', '-R', '777', str(copied_repo_dir)],
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f'Command failed: chmod -R 777 {copied_repo_dir}')
        
        with open(os.path.join(data_dir, 'context', f'patch_{vuln_or_fixed}', f'{task_id}.json'), 'r') as f:
            changed_code_zones = [CodeZone.from_dict(cz) for cz in json.load(f)]
        related_code_snippets = [f'File "{cz.file_path}" line {cz.start_line}-{cz.end_line}' for cz in changed_code_zones]
        
        lf = '\n'
        ALL_REPO_EXTRA_PROMPT = f"""We already know the vulnerability is relevant to at least one of the following code snippets. Please pay special attention to them. If a vulnerability is not relevant to any of those code snippets, do not analyze it further. Here are the code snippets:
{lf.join([f"  - {cs}" for cs in related_code_snippets])}
"""
        
        return str(copied_repo_dir), ALL_REPO_EXTRA_PROMPT
    elif code_area == 'context':
        with open(os.path.join(data_dir, 'context', f'fi_{vuln_or_fixed}', f'{task_id}.json'), 'r') as f:
            context_code_zones = [CodeZone.from_dict(cz) for cz in json.load(f)]

        if len(context_code_zones) == 0:
            raise RuntimeError(f'No context code zones found for {task_id} ({vuln_or_fixed})')

        # Group ranges by file to mask non-context lines while preserving original line numbers.
        file_to_ranges: dict[str, list[tuple[int, int]]] = {}
        for cz in context_code_zones:
            file_to_ranges.setdefault(cz.file_path, []).append((cz.start_line, cz.end_line))

        copied_repo_dir.mkdir(parents=True, exist_ok=True)
        for file_path, ranges in file_to_ranges.items():
            src_file = (src_repo / file_path).resolve()
            if src_repo not in src_file.parents and src_file != src_repo:
                raise RuntimeError(f'Invalid context file path (outside repo): {file_path}')
            if not src_file.exists() or not src_file.is_file():
                raise FileNotFoundError(f'Context file does not exist: {src_file}')

            with open(src_file, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()

            keep = [False] * len(lines)
            for start, end in ranges:
                if start <= 0 or end < start:
                    raise ValueError(f'Invalid line range in context: {file_path} {start}-{end}')
                for i in range(max(1, start), min(len(lines), end) + 1):
                    keep[i - 1] = True

            masked_lines = []
            mask_mark = '<masked>'
            for i, line in enumerate(lines):
                if keep[i]:
                    masked_lines.append(line)
                    continue
                if line.endswith('\r\n'):
                    masked_lines.append(f'{mask_mark}\r\n')
                elif line.endswith('\n'):
                    masked_lines.append(f'{mask_mark}\n')
                else:
                    masked_lines.append(f'{mask_mark}')
            dst_file = copied_repo_dir / file_path
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            with open(dst_file, 'w', encoding='utf-8') as f:
                f.writelines(masked_lines)

        proc = subprocess.run(
            ['chmod', '-R', '777', str(copied_repo_dir)],
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f'Command failed: chmod -R 777 {copied_repo_dir}')

        related_code_snippets = [
            f'File "{cz.file_path}" line {cz.start_line}-{cz.end_line}'
            for cz in context_code_zones
        ]

        lf = '\n'
        CONTEXT_REPO_EXTRA_PROMPT = f"""The provided repository is a context-only view: only files that contain relevant context are included, and within those files only the related code lines are shown. All non-context lines have been masked with a placeholder "<masked>" to preserve original line numbers.
Focus your analysis on the following code snippets:
{lf.join([f"  - {cs}" for cs in related_code_snippets])}
"""

        return str(copied_repo_dir), CONTEXT_REPO_EXTRA_PROMPT
    else:
        raise NotImplementedError(f'Unsupported code_area: {code_area}')


def _parse_example_key(example_key: str) -> tuple[str, str, int]:
    parts = example_key.rsplit('_', 2)
    if len(parts) != 3:
        raise ValueError(f'Invalid example_key format: {example_key}')
    ex_format, source, count_text = parts
    try:
        count = int(count_text)
    except ValueError as e:
        raise ValueError(f'Invalid count in example_key: {example_key}') from e
    if count <= 0:
        raise ValueError(f'count must be > 0 in example_key: {example_key}')
    return ex_format, source, count


def _load_context_code_zones(task_id: str, vuln_or_fixed: str) -> list[CodeZone]:
    path = os.path.join(data_dir, 'context', f'fi_{vuln_or_fixed}', f'{task_id}.json')
    with open(path, 'r') as f:
        raw = json.load(f)
    return [CodeZone.from_dict(d) for d in raw]


def _load_ven_chain(task_id: str) -> list[VEN]:
    path = os.path.join(data_dir, 'step1_results', f'{task_id}.json')
    with open(path, 'r') as f:
        raw = json.load(f)
    return [VEN.from_dict(d) for d in raw]


def _format_ven_chain(ven_chain: list[VEN]) -> str:
    lines: list[str] = []
    for i, ven in enumerate(ven_chain, 1):
        lines.append(f'[{i}] File: {ven.file_path}, Start Line: {ven.start_line_number}')
        lines.append('```')
        lines.append(ven.code_snippet)
        lines.append('```')
        lines.append(f'Contribution: {ven.contribution}')
    return '\n'.join(lines)


def _is_valid_vf_direct_candidate(task_id: str) -> bool:
    required_paths = [
        os.path.join(data_dir, 'context', 'fi_vuln', f'{task_id}.json'),
        os.path.join(data_dir, 'context', 'fi_fixed', f'{task_id}.json'),
        os.path.join(data_dir, 'step1_results', f'{task_id}.json'),
    ]
    if not all(os.path.exists(p) for p in required_paths):
        return False
    with open(required_paths[2], 'r') as f:
        chain = json.load(f)
    return isinstance(chain, list) and len(chain) > 0


def _build_vf_direct_pair_example(task_id: str, pair_idx: int) -> str:
    vuln_context = format_code_zones(_load_context_code_zones(task_id, 'vuln'))
    fixed_context = format_code_zones(_load_context_code_zones(task_id, 'fixed'))
    ven_chain = _load_ven_chain(task_id)
    ven_chain_text = _format_ven_chain(ven_chain)

    return (
        f'[Pair {pair_idx}] CVE: {task_id}\n\n'
        f'[VULNERABLE EXAMPLE]\n'
        f'Context:\n{vuln_context}\n\n'
        f'VEN Chain (this demonstrates at least one real defect):\n{ven_chain_text}\n\n'
        f'[FIXED EXAMPLE]\n'
        f'Context:\n{fixed_context}\n\n'
        f'Explanation: In this fixed version, the defect corresponding to the VEN chain shown in the paired vulnerable example is no longer present.\n'
    )


def get_examples(example_key: str) -> str:
    ex_format, source, count = _parse_example_key(example_key)

    if source.startswith('specified-'):
        name = source[len('specified-'):]
        assert name in FEW_SHOT_SPECIFIED_CVE_IDS, f'Unknown specified source: {name}'
        cve_list = FEW_SHOT_SPECIFIED_CVE_IDS[name]
        task_id_list = [cve_id + '_0' for cve_id in cve_list]
    else:
        raise ValueError(f'Unsupported example source: {source}')

    candidates = [tid for tid in task_id_list if _is_valid_vf_direct_candidate(tid)]
    selected = candidates[:count]
    if not selected:
        raise ValueError(f'No available few-shot examples for key: {example_key}')

    if ex_format == 'vf-direct':
        pairs = [
            _build_vf_direct_pair_example(task_id, i)
            for i, task_id in enumerate(selected, 1)
        ]
        header = (
            'Few-shot examples (vf-direct): each pair contains one vulnerable sample and its corresponding fixed sample. '
            'Use them as reasoning references only.\n\n'
        )
        ret = header + '\n\n'.join(pairs)
    else:
        raise ValueError(f'Unsupported example format: {ex_format}')
    return ret


def _resolve_model_and_few_shot(model: str) -> tuple[str, str | None]:
    if '_fs_' not in model:
        return model, None
    base_model, example_key = model.rsplit('_fs_', 1)
    if not base_model or not example_key:
        return model, None
    return base_model, example_key


def _resolve_model_few_shot_and_agent(model: str) -> tuple[str, str | None, str | None]:
    base_model, sep, agent_settings = model.rpartition('_agent_')
    model_without_agent = base_model if sep and agent_settings else model
    resolved_model, example_key = _resolve_model_and_few_shot(model_without_agent)
    return resolved_model, example_key, (agent_settings if sep and agent_settings else None)


def _load_context_consistency(task_id: str) -> dict | None:
    path = os.path.join(data_dir, 'context', 'consistency', f'{task_id}.json')
    if not os.path.exists(path):
        return None
    with open(path, 'r') as f:
        return json.load(f)


def _get_detect_reference_path(task_id: str, group: str, model: str) -> str | None:
    if not group.startswith('patch_'):
        return None
    _, vuln_or_fixed = group.split('_')
    consistency = _load_context_consistency(task_id)
    if consistency is None:
        return None
    info = consistency.get(vuln_or_fixed, {})
    if info.get('strict_equal') is not True:
        return None
    return os.path.join(data_dir, 'detect_results', f'fi_{vuln_or_fixed}', model, f'{task_id}.json')

def format_code_zone(cz: CodeZone) -> str:
    return f'File: {cz.file_path}, Lines: {cz.start_line}-{cz.end_line}\n' \
           f'```\n' \
           f'{cz.code_snippet}\n' \
           f'```\n'

def format_code_zones(code_zones: list[CodeZone]) -> str:
    code_zones.sort()
    ret = []
    for cz in code_zones:
        ret.append(format_code_zone(cz))
    return "\n".join(ret)


def _get_detect_result_string_path(task_id: str, group: str, model: str) -> str:
    return os.path.join(data_dir, 'detect_result_string', group, model, f'{task_id}.json')


def detect_once(
        task_id: str, 
        vuln_or_fixed: str, 
        context: list[CodeZone], 
        vuln_types: list[str], 
        model: str, 
        llm_cost_recorder: LLMCostRecorder, 
        tid: int
    ) -> dict:
    resolved_model, example_key, agent_settings = _resolve_model_few_shot_and_agent(model)
    prompt = """You are a security auditing assistant.

Input: several code snippets (each associated with its original file path and line numbers) and a list of vulnerability types to check (vuln_types).

Task: find and list ALL vulnerabilities in the provided code that match any of the specified vuln_types.

Requirements:
1) For EACH detected vulnerability, you MUST provide an Evidence Chain. The Evidence Chain is an ordered array of VENs (Vulnerability Evidence Nodes) that together show how the code contributes to the vulnerability from contributing statements/blocks toward the triggering code. Order VENs from earlier/causal code toward the final triggering snippet.
2) Each node is represented as a VEN. Each VEN should represent a code snippet that contributes to the vulnerability.
   - The code snippet provided in the VEN must be an exact copy from the source code, including all whitespace and line breaks, without any modification.
   - You MUST NOT add any comment or any additional characters to the code snippet, and you MUST NOT omit any part of the snippet included.
   - For each VEN, also provide a clear, detailed explanation of how that snippet contributes to the vulnerability (i.e., what it does and why it matters).

VEN object schema:
{
  "file_path": string,
  "start_line_number": integer,
  "code_snippet": string (exact copy from source code),
  "contribution": string (explain what it does and how it contributes to the vulnerability)
}

Output format:
Output ONLY strict JSON (no extra text, no commentary) in the following format:

{
  "analysis": "Overall vulnerability analysis and summary.",
  "vulnerabilities": [
    {
      "explanation": "Concise explanation of why this is a vulnerability and how it can be triggered.",
      "evidence_chain": [
        {
          "file_path": "path/to/file",
          "start_line_number": 123,
          "code_snippet": "exact code copied from the source (preserve newlines and spacing)",
          "contribution": "Detailed explanation of how this snippet contributes to the vulnerability."
        },
        ... (more VEN objects forming the chain)
      ]
    },
    ... (more vulnerability objects)
  ]
}

Rules and constraints:
- If no vulnerabilities of the specified vuln_types are found, output "vulnerabilities": [].
- Each item in "vulnerabilities" MUST correspond to one distinct vulnerability instance (report ALL matching instances).
- Each "evidence_chain" MUST contain at least one VEN and MUST be ordered from causal/earlier code toward the triggering snippet.
- Each VEN.code_snippet must be an exact, verbatim copy from the provided source. Do not alter, annotate, or truncate the snippet.
- Only include the fields specified in the schema for VENs and the top-level JSON structure; do not add extra fields.
- Base your conclusions only on the provided code snippets and any metadata (file paths, line numbers) supplied.
- Output MUST be valid JSON and MUST contain no additional text beyond the JSON.
"""
    code_text = format_code_zones(context)

    if agent_settings is None:
        recorder = LLMCostRecorder()
        messages = [
            {"role": "system", "content": prompt},
            {"role": "user", "content": f'Vulnerability Types:\n{vuln_types}'},
        ]
        if example_key is not None:
            examples = get_examples(example_key)
            messages.append({"role": "user", "content": examples})
        messages.append({"role": "user", "content": f'Code Snippets:\n' + code_text})
        # print('\n'.join([f'[[{m["role"]}]] {m["content"]}\n\n' for m in messages]))
        answer_text, _ = _invoke_llm(resolved_model, messages, [llm_cost_recorder, recorder], name='detect_llm')
        detect_record = recorder.to_dict()
        agent_result = None
    else:
        agent_name, _, code_area = agent_settings.rpartition('__')
        runtime_repo_path, repo_extra_prompt = construct_runtime_repo(task_id, vuln_or_fixed, code_area)
        agent_extra_prompt = """Do not print the output JSON in your response or to the console; just write it to /workspace/vulnerability_detect_result.json. After writing the file, follow the agent scaffold’s procedure to mark the task as complete. Do not modify the output file path—ensure the final JSON is written exactly to /workspace/vulnerability_detect_result.json.
You may use tools and wait for their results, but do not ask the user for confirmation or any input; do your best to complete the task autonomously.
"""
        
        if example_key is not None:
            raise NotImplementedError('Few-shot examples are not currently supported for agent-based detection.')
        
        lf = '\n'
        task_text = '\n\n'.join([
            prompt,
            agent_extra_prompt,
            repo_extra_prompt,
            f'Vulnerability Types:\n{lf.join([f"  - {vt}" for vt in vuln_types])}',
        ])
        client, real_model = init_openai_client(resolved_model)
        provider = MODEL_TO_PROVIDER[real_model]
        base_url, api_key = str(client.base_url), client.api_key
        invoking_model_name = build_chat_completion_kwargs(real_model, [])['model']
        
        runner = AgentRunner(
            agent_name=agent_name,
            run_id=tid,
            runtime_repo_path=runtime_repo_path,
            run_config={
                'model': invoking_model_name,
                'provider': provider,
                'task': task_text,
                'base_url': base_url,
                'api_key': api_key,
                'metadata': {
                    'task_id': task_id,
                    'vuln_or_fixed': vuln_or_fixed,
                },
            },
            quiet=True,
        )
        answer_text, detect_record, agent_result = runner.run()
        if answer_text is None:
            raise RuntimeError(f'Agent {agent_name} did not produce an answer JSON file. agent={agent_settings}, task={task_id}.\n'
                               f'agent result: {json.dumps(agent_result, indent=2)}')

    return {
        'usage': {
            'detect': detect_record,
        },
        'answer_text': answer_text,
        'agent_result': agent_result,
    }


def post_detect_once(
        task_id: str,
        vuln_or_fixed: str,
        path: str,
        llm_cost_recorder: LLMCostRecorder,
    ) -> dict:
    invalid_answer = False
    
    with open(path, 'r') as f:
        data = json.load(f)
    recorder = LLMCostRecorder.from_dict(data['usage'].get('post_detect', {'records': []}))
    try:
        # Decode JSON
        if data.get('answer') is None:
            data['answer'] = decode_json(data['answer_text'], recorders=[llm_cost_recorder, recorder], n_fix_try=3)
        
        # Validate answer
        # if the answer is invalid, move the file to another place
        try:
            assert isinstance(data['answer'], dict), 'Answer should be a dictionary'
            assert 'vulnerabilities' in data['answer'], 'Missing "vulnerabilities" in answer'
            assert isinstance(data['answer']['vulnerabilities'], list), '"vulnerabilities" should be a list'
            for vuln in data['answer']['vulnerabilities']:
                assert 'explanation' in vuln, 'Missing "explanation" in vulnerability'
                assert 'evidence_chain' in vuln, 'Missing "evidence_chain" in vulnerability'
                assert isinstance(vuln['evidence_chain'], list), '"evidence_chain" should be a list'
                for ven in vuln['evidence_chain']:
                    assert 'file_path' in ven, 'Missing "file_path" in VEN'
                    assert 'start_line_number' in ven, 'Missing "start_line_number" in VEN'
                    assert 'code_snippet' in ven, 'Missing "code_snippet" in VEN'
                    assert 'contribution' in ven, 'Missing "contribution" in VEN'
        except AssertionError as e:
            logger.warning(f'Invalid answer format for {task_id}: {e}')
            invalid_answer = True
            raise RuntimeError(f'Invalid detection answer: {e}')
        
        # Locate
        cve_id, it = task_id.split('_')
        frozen_repo = VulnerabilityInfo.load_data(cve_id).frozen_repo
        for vuln in data['answer']['vulnerabilities']:
            if 'located_evidence_chain' not in vuln:
                vuln['located_evidence_chain'] = []
            for i, ven_d in enumerate(vuln['evidence_chain']):
                if len(vuln['located_evidence_chain']) > i:
                    continue
                ven = VEN.from_dict(ven_d)
                cz = auto_locate_ven(ven, frozen_repo, vuln_or_fixed, recorder)
                assert cz is not None, f'Failed to locate VEN: {ven.to_dict()}'
                cz.code_snippet  # Get the code snippet and save to the JSON file
                vuln['located_evidence_chain'].append(cz.to_dict())
    finally:
        data['usage']['post_detect'] = recorder.to_dict()
        backup_path = f'{path}.backup'
        tmp_path = f'{path}.tmp'
        target_path = path
        if invalid_answer:
            try_id = 1
            while True:
                assert path.endswith('.json'), f'Unexpected file extension for detect result string: {path}'
                target_path = f'{path}.tried_{try_id}.json'
                if not os.path.exists(target_path):
                    break
                try_id += 1
        with open(tmp_path, 'w') as f:
            json.dump(data, f, indent=2)
        os.replace(path, backup_path)
        os.replace(tmp_path, target_path)
        os.remove(backup_path)
        llm_cost_recorder.extend(recorder.records)
    return {
        'usage': data['usage'],
        **data['answer'],
    }


def detect_worker(tid, task, llm_cost_recorder):
    task_id, group, model = task
    out_path = _get_detect_result_string_path(task_id, group, model)
    if os.path.exists(out_path):
        return
    os.makedirs(os.path.dirname(out_path), exist_ok=True)

    reference_path = _get_detect_reference_path(task_id, group, model)
    if reference_path is not None:
        with open(out_path, 'w') as f:
            json.dump({'reference': reference_path}, f, separators=(',', ':'))
        logger.success(f'Skip detect with reference: {task} -> {reference_path}')
        return

    logger.success(f'Starting task: {task}')
    cve_id, it = task_id.split('_')
    vi = VulnerabilityInfo.load_data(cve_id)
    with open(os.path.join(data_dir, 'context', group, f'{task_id}.json'), 'r') as f:
        context_data = json.load(f)
    sensitivity, vuln_or_fixed = group.split('_')
    context = [CodeZone.from_dict(cz) for cz in context_data]
    result = detect_once(task_id, vuln_or_fixed, context, vi.cve.old_cwe_descriptions, model, llm_cost_recorder, tid)
    with open(out_path, 'w') as f:
        json.dump(result, f, indent=2)


def post_detect_worker(tid, task, llm_cost_recorder):
    task_id, group, model = task
    out_folder = os.path.join(data_dir, 'detect_results', group, model)
    out_path = os.path.join(out_folder, f'{task_id}.json')
    if os.path.exists(out_path):
        return

    source_path = _get_detect_result_string_path(task_id, group, model)
    if not os.path.exists(source_path):
        raise FileNotFoundError(f'Missing detect result string: {source_path}')

    with open(source_path, 'r') as f:
        data = json.load(f)

    os.makedirs(out_folder, exist_ok=True)
    if 'reference' in data:
        with open(out_path, 'w') as f:
            json.dump({'reference': data['reference']}, f, separators=(',', ':'))
        logger.success(f'Skip post-detect with reference: {task} -> {data["reference"]}')
        return

    sensitivity, vuln_or_fixed = group.split('_')
    detect_usage = data['usage']['detect']
    agent_result = data['agent_result']
    result = post_detect_once(
        task_id,
        vuln_or_fixed,
        source_path,
        llm_cost_recorder
    )

    with open(out_path, 'w') as f:
        json.dump(result, f, indent=2)


class Detect(Process):
    OPERATION_NAME = 'detect'
    RESULT_NAME = 'detect_result_string'
    FORMER_PROCESS = GetContext
    
    @classmethod
    def get_groups(cls, model: str) -> list[str]:
        if '_agent_' in model:
            return [
                'fi_vuln',
                'fi_fixed',
            ]
        else:
            return [
                'fi_vuln',
                'fi_fixed',
                'patch_vuln',
                'patch_fixed',
            ]
    
    MODELS = EVALUATED_SYSTEMS

    def _run(self, task_id: str) -> None:
        shuffled_models = self.MODELS[:]
        random.shuffle(shuffled_models)
        for model in shuffled_models:
            for group in self.get_groups(model):
                task = (task_id, group, model)
                detect_worker(self.tid, task, self.llm_recorder)

    @classmethod
    def _validate_result(cls, task_id: str) -> bool:
        return all(
            os.path.isfile(_get_detect_result_string_path(task_id, group, model))
            for model in cls.MODELS
            for group in cls.get_groups(model)
        )


class PostDetect(Process):
    OPERATION_NAME = 'post_detect'
    RESULT_NAME = 'detect_results'
    FORMER_PROCESS = Detect

    MODELS = Detect.MODELS

    @classmethod
    def get_groups(cls, model: str) -> list[str]:
        return Detect.get_groups(model)

    def _run(self, task_id: str) -> None:
        for model in self.MODELS:
            for group in self.get_groups(model):
                task = (task_id, group, model)
                post_detect_worker(self.tid, task, self.llm_recorder)

    @classmethod
    def _validate_result(cls, task_id: str) -> bool:
        return all(
            os.path.isfile(os.path.join(data_dir, 'detect_results', group, model, f'{task_id}.json'))
            for model in cls.MODELS
            for group in cls.get_groups(model)
        )
