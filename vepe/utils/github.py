import os
import sys
import time
import requests

from dotenv import load_dotenv
from loguru import logger

load_dotenv()
_github_token = None


def get_github_api_headers():
    global _github_token
    if _github_token is None:
        _github_token = os.getenv('GITHUB_TOKEN')
    assert _github_token is not None
    return {
        'Authorization': f'token {_github_token}',
        'Accept': 'application/vnd.github.v3+json'
    }


def check_github_rate_limit(threshold=30, token=None, resource='core'):
    if token is None:
        token = os.environ.get('GITHUB_TOKEN')

    headers = {}
    if token:
        headers['Authorization'] = f'token {token}'

    resp = requests.get('https://api.github.com/rate_limit', headers=headers, timeout=10)
    if resp.status_code != 200:
        logger.warning(f'Failed to fetch GitHub rate limit: {resp.status_code} {resp.text}')
        return

    data = resp.json()
    resources = data.get('resources', {})
    if resource not in resources:
        raise ValueError(f"Unknown resource: {resource}")

    info = resources[resource]
    remaining = info['remaining']
    limit = info['limit']
    reset_ts = info['reset']

    reset_in = max(0, reset_ts - int(time.time()))

    logger.debug(f"github.{resource}: remaining={remaining} limit={limit} reset_in={reset_in}s")

    if remaining <= threshold:
        logger.info(f'GitHub limit reached threshold: sleeping for reset in {reset_in} seconds.')
        time.sleep(reset_in + 1)
        return check_github_rate_limit(threshold, token, resource)

    return True
