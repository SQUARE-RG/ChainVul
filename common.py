import json
import os
from vepe.base import data_dir

def agent_configs(model: str, agent_names: list[str], code_areas: list[str]):
    return [f'{model}_agent_{agent_name}__{code_area}' for agent_name in agent_names for code_area in code_areas]

EVALUATED_SYSTEMS = [
    # Agent example
    # *agent_configs('gpt-5.5@openai', ['msa', 'opencode'], ['context', 'all']),
    
    # LLM example
    # 'gpt-5.5@openai',
]

n_threads = 8

SERVICE_MODELS = {
    'summary_ref': 'SERVICE_MODEL_UNSET',
    'step1': 'SERVICE_MODEL_UNSET',
    'fix_json': 'SERVICE_MODEL_UNSET',
    'fix_code_snippet': 'SERVICE_MODEL_UNSET',
    'get_scope': 'SERVICE_MODEL_UNSET',
    'match': 'SERVICE_MODEL_UNSET',
}

with open(os.path.join(data_dir, 'cve_list', f'dataset.json'), 'r') as f:
    cve_list = json.load(f)

