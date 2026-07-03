from __future__ import annotations

import json
import os

from common import SERVICE_MODELS
from detect import format_code_zones
from get_context import GetContext
from step1 import invoke_llm_json
from step2 import CodeZone, TriggerChain
from vepe.base import data_dir
from vepe.process import LLMCostRecorder, Process
from vepe.processor.base import VulnerabilityInfo


def load_fi_vuln_context(task_id: str) -> list[CodeZone]:
    path = os.path.join(data_dir, "context", "fi_vuln", f"{task_id}.json")
    with open(path, "r") as f:
        raw = json.load(f)
    return [CodeZone.from_dict(item) for item in raw]


def get_scope_text(task_id: str, model: str, llm_cost_recorder: LLMCostRecorder) -> dict:
    cve_id, _ = task_id.split("_")
    vi = VulnerabilityInfo.load_data(cve_id)
    trigger_chain = TriggerChain.load_cve_chain(task_id).format()
    patch_text = vi.fix.patch
    fi_vuln_context = format_code_zones(load_fi_vuln_context(task_id))

    prompt = """You are a security auditing assistant.

Task:
Describe the Vulnerability Instances Scope for a CVE fix.

Concepts:
- Patch: Code changes that fix one vulnerability class, possibly across multiple files.
- Vulnerability Instance: One concrete occurrence of that vulnerability with an execution path and key values.
- Trigger Chain: A sequence of VENs (Vulnerability Evidence Nodes) from one or more observed instances.
- Vulnerability Instances Scope: The set of all instances addressed by this patch.

Inputs:
You will receive trigger chain + patch + relevant code.

Primary objective:
Use the patch as ground truth for what is fixed, and describe the full set of defect instances that this patch is intended to cover.
Use trigger chain only as auxiliary evidence for code citation and localization, not as the scope boundary.

Scope selection rules (high priority):
- Keep conditions that are necessary for the fixed defect family.
- Exclude path-specific transient states (intermediate parsing states, contingent preprocessing branches, format-specific partial progress) unless they are truly required across fixed cases.
- If multiple fixed paths exist, avoid locking scope to one observed VEN path.

Generalization rules (avoid syntax overfitting):
- Describe scope at semantic operation level, not one concrete syntax form.
- Merge syntactic variants that represent the same vulnerable operation.
- Keep variable/function-level grounding when it materially defines the boundary.

Example (NPD):
- Bad (too narrow): "read x->a triggers crash"
- Good: "dereference of pointer x without guaranteed non-null" (covers x->field, *x, x[i], or API calls that dereference x)

Scope writing constraints:
- Code-grounded and concrete, not generic CWE slogans.
- Define clear inclusion boundaries with necessary behavioral predicates.
- Do not mention the patch text itself in scope bullets.

Quality target:
- No under-approximation: include all defect instances that the patch fixes, as supported by provided evidence.
- No over-approximation: exclude behaviors that are not fixed by this patch.
- If evidence is insufficient for certainty, keep scope conservative and explain uncertainty in analysis.

Output format:
Return valid JSON only.
{
    "analysis": "How you derived scope from the patch, including any uncertainty.",
    "no_under_approximation": "Why the scope covers the fixed defect family indicated by the patch.",
    "no_over_approximation": "Why the scope excludes behaviors outside what this patch fixes.",
    "scope": "Bullet points only, newline-separated, each line starting with '- '."
}
""".strip()

    messages = [
        {"role": "system", "content": prompt},
        {"role": "user", "content": f"{trigger_chain}"},
        {"role": "user", "content": f"[Patch]\n{patch_text}"},
        {"role": "user", "content": f"[Relevant Code]\n{fi_vuln_context}"},
    ]

    recorder = LLMCostRecorder()
    resp_json = invoke_llm_json(
        model=model,
        messages=messages,
        recorders=[llm_cost_recorder, recorder],
        name='get_scope',
    )
    return {
        "task_id": task_id,
        "analysis": resp_json.get("analysis", "").strip(),
        "no_under_approximation": resp_json.get("no_under_approximation", "").strip(),
        "no_over_approximation": resp_json.get("no_over_approximation", "").strip(),
        "scope": str(resp_json["scope"]).strip(),
        "usage": recorder.to_dict(),
    }


class GetScope(Process):
    OPERATION_NAME = "get_scope"
    RESULT_NAME = "scopes"
    FORMER_PROCESS = GetContext
    MODEL = SERVICE_MODELS['get_scope']

    def _run(self, task_id: str) -> None:
        result = get_scope_text(
            task_id=task_id,
            model=self.MODEL,
            llm_cost_recorder=self.llm_recorder,
        )
        out_path = os.path.join(data_dir, self.RESULT_NAME, f"{task_id}.json")
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w") as f:
            json.dump(result, f, indent=2)
