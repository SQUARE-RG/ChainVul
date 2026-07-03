from run_base import *

import time

def build_command(run_config: dict) -> str:
    model = run_config['model']
    provider = run_config['provider']['opencode']
    task = run_config['task'].replace('"', '\\"')
    base_url = run_config['base_url']
    api_key = run_config['api_key']
    extra_config = dict()
    if model.lower().startswith("deepseek"):
        if model.lower().endswith("-thinking"):
            model = model[:-len("-thinking")]
        else:
            extra_config = {"thinking": {"type": "disabled"}}
    config = {
        "$schema": "https://opencode.ai/config.json",
        "model": f'{provider}/{model}',
        "default_agent": "build",
        "agent": {
            "build": {
                "temperature": 0,
                **extra_config,
            }
        },
        "provider": {
            provider: {
                # "models": {
                #     model: {}
                # },
                "options": {
                    "baseURL": base_url,
                    "apiKey": api_key
                }
            }
        }
        
    }
    print(f'[RUNNER] Generated OPENCODE config:\n{json.dumps(config, ensure_ascii=False, indent=2)}')
    os.makedirs("/tmp/.opencode", exist_ok=True)
    with open("/tmp/.opencode/opencode.jsonc", "w") as f:
        json.dump(config, f, ensure_ascii=False, indent=2)

    return (
        f'OPENCODE_DISABLE_PROJECT_CONFIG=1 '
        f'OPENCODE_CONFIG_DIR=/tmp/.opencode '
        f'/opt/opencode'
        # f' --print-logs'
        # f' --log-level DEBUG'
        f' run'
        f' --format json'
        f' "{task}"'
        f' | tee /workspace/trajectory.jsonl'
    )


def collect_trajectory() -> dict:
    trajectory_path = Path("/workspace/trajectory.jsonl")
    
    try_count = 0
    while True:
        session_id_set = set()
        with open(trajectory_path, "r") as f:
            for line in f:
                try:
                    session_id = json.loads(line)['sessionID']
                    session_id_set.add(session_id)
                except json.JSONDecodeError as e:
                    print(f'Warning: trajectory.jsonl has an invalid line, error: {e}')
        assert len(session_id_set) == 1, f"Expected exactly one sessionID in trajectory, but found multiple: {session_id_set}"
        session_id = session_id_set.pop()
        
        try:
            run_command(f'/opt/opencode export {session_id} > /workspace/trajectory.json')
            # file_size = -1
            # while True:
            #     if trajectory_path.exists():
            #         new_size = trajectory_path.stat().st_size
            #         print(f'file_size={new_size}')
            #         if new_size == file_size:
            #             break
            #         file_size = new_size
            print(f'Waiting after the exportion')
            time.sleep(10)
            with open("/workspace/trajectory.json", "r") as f:
                trajectory_text = f.read()
                trajectory = json.loads(trajectory_text)
        except Exception as exc:
            time.sleep(30)
            if try_count < 3:
                print(f"Failed to parse trajectory JSON, retrying... (try_count={try_count}, error={exc})")
                try_count += 1
            else:
                raise RuntimeError(f"Failed to parse trajectory JSON. Error: {exc}\n")
        else:
            return trajectory


def main():
    run_agent(
        agent_name='opencode', 
        command_constructor=build_command,
        trajectory_collector=collect_trajectory
    )

if __name__ == "__main__":
    main()
