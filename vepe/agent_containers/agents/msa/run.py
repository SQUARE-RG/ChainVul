from run_base import *

import yaml

def build_command(run_config: dict) -> str:
    model = run_config['model']
    provider = run_config['provider']['msa']
    task = run_config['task'].replace('"', '\\"')
    base_url = run_config['base_url']
    api_key = run_config['api_key']
    extra_config = dict()
    if model.lower().startswith("deepseek"):
        if model.lower().endswith("-thinking"):
            model = model[:-len("-thinking")]
        else:
            extra_config = {"extra_body": {"thinking": {"type": "disabled"}}}
    
    my_config = {
        'model': {
            'model_name': model,
            'model_kwargs': {
                'temperature': 0.0,
                'custom_llm_provider': provider,
                'api_base': base_url,
                'api_key': api_key,
                **extra_config,
            },
            'cost_tracking': 'ignore_errors',
        }
    }
    print(f'my-config.yaml: {json.dumps(my_config, indent=2)}')
    with open("/tmp/my-config.yaml", "w") as f:
        yaml.dump(my_config, f, allow_unicode=True)

    
    return (
        f'mini-swe-agent'
        f' --config /home/user/.local/lib/python3.12/site-packages/minisweagent/config/mini.yaml'
        f' --config /tmp/my-config.yaml'
        f' --task "{task}"'
        f' --yolo'
        f' --exit-immediately'
        f' --output /workspace/trajectory.json'
    )

def collect_trajectory() -> dict:
    trajectory_path = Path("/workspace/trajectory.json")
    with open(trajectory_path, "r") as f:
        trajectory = json.load(f)
    return trajectory

def main():
    run_agent(
        agent_name='msa', 
        command_constructor=build_command,
        trajectory_collector=collect_trajectory,
    )


if __name__ == "__main__":
    main()
