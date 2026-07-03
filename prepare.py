import argparse
import json
import os.path
import random
import re
import sys
import traceback
import time

from loguru import logger
from tqdm import tqdm

from vepe.base import data_dir
from vepe.dataset import Dataset
from vepe.processor.base import VulnerabilityInfo
from vepe.utils.github import check_github_rate_limit
from vepe.utils.threads import run_tasks_with_threads
from vepe.utils.error import no_error_repeat

n_threads = 10


def prepare_vi(i, vuln: tuple[str, str, str, str]):
    n_check = 5
    if (i // n_threads) % n_check == 0:
        # check github limit
        check_github_rate_limit(threshold=n_threads * n_check + 50)
    cve_id, repo_owner, repo_name, fixed_commit_id = vuln
    try:
        vi = VulnerabilityInfo.from_github(
            cve_id=cve_id,
            repo_owner=repo_owner,
            repo_name=repo_name,
            fixed_commit_id=fixed_commit_id
        )
        vi.save_data(cve_id)
    except Exception as e:
        logger.error(f"Failed to prepare VulnerabilityInfo for {cve_id} in {repo_owner}/{repo_name}: {e}")
        traceback.print_exception(e)


@no_error_repeat
def clone_repo(cve_id: str):
    vi = VulnerabilityInfo.load_data(cve_id)
    vi.frozen_repo.clone_repo()
    vi.frozen_repo.prepare_fixed_repo()


def main():
    print('Environment Preparation\n'
          'WARNING: this will REPLACE ALL EXISTING DATA, only keep the cloned repositories.')
    if input('Are you sure to continue? [y/N]').lower() != 'y':
        print('Operation cancelled by user.')
        sys.exit(0)
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest='mode', required=True)
    parser_build = subparsers.add_parser(
        'build',
        help='Build dataset from a list of vulnerability basics'
    )
    parser_build.add_argument(
        'source',
        type=str,
        help=(
            'Path to JSON containing list of '
            '(cve_id, github_repo_owner, github_repo_name, fixed_commit_id). '
            'Example: all the vulnerabilities in MegaVul whose repository is hosted on GitHub (dataset/megavul_github.json)'
        )
    )
    parser_load = subparsers.add_parser(
        'load',
        help='Load an existing prepared dataset'
    )
    parser_load.add_argument(
        'dataset',
        type=str,
        help=(
            'Path to JSON of a prepared dataset to evaluate '
            'Example: our dataset ChainVul (dataset/ChainVul.json)'
        )
    )
    args = parser.parse_args()
    
    if args.mode == 'build':
        # Source: CVE-ID, repo(owner/name), fixed_commit_id
        with open(args.source, 'r') as f:
            vl = json.load(f)
        cve_ids = [v[0] for v in vl]
        existing = VulnerabilityInfo.get_all_names()
        vl = list(filter(lambda x: x[0] not in existing, vl))
        run_tasks_with_threads(vl, prepare_vi, max_workers=n_threads)
        with open(os.path.join(data_dir, 'cve_list', f'dataset.json'), 'w') as f:
            json.dump(cve_ids, f)
    elif args.mode == 'load':
        path = args.dataset
        dataset = Dataset.from_json(path)
        dataset.unpack('dataset')
        cve_ids = dataset.cve_id_list
    else:
        raise ValueError(f"Unknown mode: {args.mode}")

    # until here, make sure VulnerabilityInfo is ready
    for cve_id in tqdm(cve_ids, desc=f'Clone repositories'):
        clone_repo(cve_id)

if __name__ == '__main__':
    main()
