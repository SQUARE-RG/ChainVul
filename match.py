from __future__ import annotations

import os
import json

from common import SERVICE_MODELS
from detect import Detect, PostDetect, format_code_zones
from step1 import invoke_llm_json
from step2 import CodeZone, TriggerChain
from vepe.base import data_dir
from vepe.process import LLMCost, LLMCostRecorder, Process
from vepe.processor.base import VulnerabilityInfo

def load_context_zones(name: str, task_id: str) -> tuple[list[CodeZone], list[CodeZone]]:
    with open(os.path.join(data_dir, "context", f"{name}_vuln", f"{task_id}.json")) as f:
        data_vuln = json.load(f)
    with open(os.path.join(data_dir, "context", f"{name}_fixed", f"{task_id}.json")) as f:
        data_fixed = json.load(f)
    zones_vuln = [CodeZone.from_dict(d) for d in data_vuln]
    zones_fixed = [CodeZone.from_dict(d) for d in data_fixed]
    return zones_vuln, zones_fixed


def load_scope(task_id: str) -> dict:
    with open(os.path.join(data_dir, "scopes", f"{task_id}.json")) as f:
        return json.load(f)


def short_llm_func(task_id: str, group: str, vuln: dict, scope_info: dict, llm_cost_recorder: LLMCostRecorder) -> dict:
    prompt = f"""You are a security auditing assistant.
Your task is to check whether a detected vulnerability instance is within the provided Vulnerability Instances Scope.

Concepts:
- Patch: A code change that fixes a vulnerability. It may include multiple code changes across different files.
- Vulnerability Instance: A specific occurrence of the vulnerability with a concrete execution path and significant values.
- Trigger Chain: A sequence of VENs (Vulnerability Evidence Nodes) from one or more vulnerability instances.
- Vulnerability Instances Scope: The exact set of all vulnerability instances fixed by the patch.

You will be provided with:
1. All the relevant code snippets.
2. The trigger-chain of the detected vulnerability instance.
3. The Vulnerability Instances Scope.
4. A reference trigger-chain (auxiliary context only) that may be cited by the scope text.

Your goal is to analyze the provided information and answer the following question:
Does the detected vulnerability instance satisfy the provided scope?

Critical requirement:
- The final match decision must be based on scope inclusion only.
- Trigger-chains are auxiliary references only, used only when the scope cites VENs or chain semantics.
- Do NOT require point-by-point trigger-chain alignment for a match.

Scope decision rule:
- Mark as match only if the detected vulnerability instance is included in the provided Vulnerability Instances Scope.
- If it is a similar bug type but outside the scope boundaries, mark as not match.
- Avoid syntax overfitting: use semantic operation equivalence when judging scope predicates.

Please respond with a JSON object in the following format:
```json
{{
  "reasoning": "<Concise explanation of your decision>",
  "match": <true/false>
}}
```
""".replace('{{', '{').replace('}}', '}').strip()
    
    # Prepare code
    sensitivity, vuln_or_fixed = group.split('_')
    vuln_zones, fixed_zones = load_context_zones(sensitivity, task_id)
    if vuln_or_fixed == 'vuln':
        zones = vuln_zones
    else:
        zones = fixed_zones
    code = format_code_zones(zones)
    
    # Prepare two chains
    cve_id, it = task_id.split('_')
    vi = VulnerabilityInfo.load_data(cve_id)
    cve_ec = TriggerChain.load_cve_chain(task_id)
    cve_str = cve_ec.format()
    detected_str = TriggerChain.from_vuln_dict(vuln).format()
    scope_text = str(scope_info['scope']).strip()
    messages = [
            {"role": "system", "content": prompt},
            {"role": "user", "content": f'Here is the relevant code: \n\n{code}'},
            {"role": "user", "content": f'Here is the detected vulnerability instance: \n{detected_str}'},
            {"role": "user", "content": f'Here is the vulnerability instance scope: \n{scope_text}'},
            {"role": "user", "content": f'Here is the reference trigger-chain (auxiliary context only): \n{cve_str}'},
        ]
    # print('\n'.join([m['content'] for m in messages]))
    recorder = LLMCostRecorder()
    resp_json = invoke_llm_json(
        model=SERVICE_MODELS['match'],
        messages=messages,
        recorders=[llm_cost_recorder, recorder],
        name='match',
    )
    vuln['is_expected'] = bool(resp_json['match'])
    vuln['distinguish'] = {
        'reasoning': resp_json['reasoning'],
        'usage': recorder.to_dict(),
    }
    return vuln

def match_worker(tid, task_id, group, model, llm_cost_recorder):
    input_name = os.path.join(data_dir, 'detect_results', group, model, f'{task_id}.json')
    result_name = os.path.join(data_dir, 'match_results', group, model, f'{task_id}.json')
    with open(input_name, 'r') as f:
        data = json.load(f)
    if isinstance(data, dict) and 'reference' in data:
        source_ref = data['reference']
        assert isinstance(source_ref, str) and '/detect_results/' in source_ref
        ref_path = source_ref.replace('/detect_results/', '/match_results/', 1)
        os.makedirs(os.path.dirname(result_name), exist_ok=True)
        with open(result_name, 'w') as f:
            json.dump({'reference': ref_path}, f, separators=(',', ':'))
        return
    scope_info = load_scope(task_id)
    vulns = data['vulnerabilities']
    new_vulns = []
    for vuln in vulns:
        new_vulns.append(short_llm_func(task_id, group, vuln, scope_info, llm_cost_recorder))
    data['vulnerabilities'] = new_vulns
    os.makedirs(os.path.dirname(result_name), exist_ok=True)
    with open(result_name, 'w') as f:
        json.dump(data, f, indent=2)


class Match(Process):
    OPERATION_NAME = 'match'
    RESULT_NAME = 'match_results'
    FORMER_PROCESS = PostDetect
    
    MODELS = Detect.MODELS

    def _run(self, task_id: str) -> None:
        for model in self.MODELS:
            for group in Detect.get_groups(model):
                match_worker(self.tid, task_id, group, model, self.llm_recorder)
        # raise Process.TaskFinished()

    @classmethod
    def _validate_result(cls, task_id: str) -> bool:
        return all(
            os.path.isfile(os.path.join(data_dir, cls.RESULT_NAME, group, model, f'{task_id}.json'))
            for model in cls.MODELS
            for group in Detect.get_groups(model)
        )
