from __future__ import annotations

import hashlib
import json
import os.path
import re
import shutil
import tempfile
import time

import requests
from loguru import logger
from git import Repo

from vepe.base import Dictable, data_dir, read_lines_with_auto_encoding
from vepe.utils.github import get_github_api_headers
from vepe.utils.screen import screen_run, screen_kill


class FrozenRepo(Dictable):
    def __init__(self, platform: str, owner: str, name: str, fixed_commit_id: str,
                 vuln_commit_id: str | None = None):
        self._commit_data = None
        self.platform = platform
        self.owner = owner
        self.name = name
        self.fixed_commit_id = fixed_commit_id
        if vuln_commit_id is None:
            vuln_commit_id = self.get_vuln_commit_id()
        self.vuln_commit_id = vuln_commit_id

    @classmethod
    def from_dict(cls, data: dict):
        return cls(
            platform=data['platform'],
            owner=data['owner'],
            name=data['name'],
            fixed_commit_id=data['fixed_commit_id'],
            vuln_commit_id=data['vuln_commit_id'],
        )

    def to_dict(self) -> dict:
        return {
            'platform': self.platform,
            'owner': self.owner,
            'name': self.name,
            'fixed_commit_id': self.fixed_commit_id,
            'vuln_commit_id': self.vuln_commit_id,
        }

    @classmethod
    def from_str(cls, repo_str: str) -> FrozenRepo:
        match = re.match(r'^(.*?):(.*?)/(.*?)@(.*?)$', repo_str)
        if not match:
            raise ValueError(f'Invalid repo string: {repo_str}')
        return cls(
            platform=match.group(1),
            owner=match.group(2),
            name=match.group(3),
            fixed_commit_id=match.group(4),
            vuln_commit_id=None
        )

    def __str__(self):
        return f'{self.platform}:{self.owner}/{self.name}@{self.fixed_commit_id}'
    
    @property
    def project_str(self):
        return f'{self.owner}_-_{self.name}'

    def __repr__(self):
        return str(self)

    def __hash__(self):
        return hash(str(self))

    @property
    def hash_str(self):
        return hashlib.md5(str(self).encode()).hexdigest()

    @property
    def underline_name(self):
        return f'{self.platform}_{self.owner}_{self.name}_{self.fixed_commit_id[:6]}_{self.hash_str[:6]}'

    def get_full_underline_name(self, vuln_or_fixed: str):
        return f'{self.platform}_{self.owner}_{self.name}_{self.fixed_commit_id[:6]}_{self.hash_str[:6]}_{vuln_or_fixed}'

    PATH_STORAGE = os.path.join(data_dir, 'repo_path.json')

    def store_path(self, path: str):
        if not os.path.exists(self.PATH_STORAGE):
            with open(self.PATH_STORAGE, 'w') as f:
                json.dump(dict(), f)
        with open(self.PATH_STORAGE) as f:
            path_dict = json.load(f)
        if str(self) in path_dict and path_dict[str(self)] == path:
            return
        path_dict[str(self)] = path
        with open(self.PATH_STORAGE, 'w') as f:
            json.dump(path_dict, f, indent=4)

    @property
    def repo_url(self) -> str:
        if self.platform == 'github':
            return f'https://github.com/{self.owner}/{self.name}.git'
        else:
            raise NotImplementedError()
        
    @property
    def fixed_commit_url(self) -> str:
        if self.platform == 'github':
            return f'https://github.com/{self.owner}/{self.name}/commit/{self.fixed_commit_id}'
        else:
            raise NotImplementedError()
    
    @classmethod
    def from_commit_url(cls, commit_url: str) -> FrozenRepo:
        match = re.match(r'^https://github\.com/(.*?)/(.*?)/commit/(.*?)$', commit_url)
        if not match:
            raise ValueError(f'Invalid commit URL: {commit_url}')
        return cls(
            platform='github',
            owner=match.group(1),
            name=match.group(2),
            fixed_commit_id=match.group(3),
            vuln_commit_id=None
        )

    @staticmethod
    def clean_repo(repo: Repo):
        if repo.is_dirty(untracked_files=True):
            logger.warning(f'Repo {repo.working_dir} is dirty. Cleaning untracked files and resetting changes.')
            # repo.git.clean('-fdx')
            repo.git.reset('--hard')

    @property
    def _vuln_path(self) -> str | None:
        for _ in range(3):
            try:
                if not os.path.exists(self.PATH_STORAGE):
                    with open(self.PATH_STORAGE, 'w') as f:
                        json.dump(dict(), f)
                with open(self.PATH_STORAGE) as f:
                    ret = json.load(f).get(str(self))
                    # self.clean_repo(repo)
                return ret
            except json.JSONDecodeError:
                time.sleep(0.1)
                continue
        raise RuntimeError(f'Failed to parse {self.PATH_STORAGE} as JSON')
    
    @property
    def vuln_path(self) -> str | None:
        ret = self._vuln_path
        repo = Repo(ret)
        repo.git.checkout(self.vuln_commit_id)
        return ret
    
    @property
    def fixed_path(self) -> str | None:
        if self.vuln_path is None:
            return None
        fixed_repo_path = os.path.join(data_dir, 'fixed_repo', self.underline_name)
        if not os.path.exists(os.path.join(fixed_repo_path, '.success')):
            return None
        repo = Repo(fixed_repo_path)
        # self.clean_repo(repo)
        repo.git.checkout(self.fixed_commit_id)
        return fixed_repo_path
    
    def get_path(self, vuln_or_fixed: str) -> str | None:
        if vuln_or_fixed == 'vuln':
            return self.vuln_path
        elif vuln_or_fixed == 'fixed':
            return self.fixed_path
        else:
            raise ValueError(f'Invalid vuln_or_fixed: {vuln_or_fixed}')
    
    @property
    def size(self) -> int:  # kB
        vuln_path = self.vuln_path
        assert vuln_path is not None, f'Getting size for non-cloned repo {self}'
        size_path = os.path.join(vuln_path, '.repo_size')
        if os.path.exists(size_path):
            with open(size_path) as f:
                d = f.read().strip()
            if d.isdigit():
                return int(d)
        total_size = self.get_size()
        with open(size_path, 'w') as f:
            f.write(str(total_size))
        return total_size

    def find_same_repo_path(self) -> str | None:
        with open(self.PATH_STORAGE) as f:
            path_dict = json.load(f)
        for repo_str in path_dict.keys():
            if repo_str.startswith(f'{self.platform}:{self.owner}/{self.name}@'):
                return path_dict[repo_str]
        return None

    def get_size(self):  # kB
        url = f"https://api.github.com/repos/{self.owner}/{self.name}"
        headers = get_github_api_headers()
        resp = requests.get(url, headers=headers)
        resp.raise_for_status()
        data = resp.json()
        return data.get("size")

    def clone_repo(self, base_path: str = os.path.join(data_dir, 'repo')):
        if self._vuln_path is not None:
            return
        size = self.get_size()
        logger.debug(f'Repo size: {size / 1e3:.2f}MB')
        path = os.path.join(base_path, self.underline_name)
        if os.path.exists(path):
            shutil.rmtree(path)
        same_repo_path = self.find_same_repo_path()
        if same_repo_path is not None:
            logger.debug(f'Copy from {same_repo_path}')
            shutil.copytree(same_repo_path, path)  # TODO: link .git folder and checkout
        else:
            if size > 1e6:
                raise Exception(f'Skip large repo: {size / 1e6:.2f}GB, {self}')
            logger.debug(f'Clone {self.underline_name}')
            screen_run(f'clone-{self.underline_name}',
                       [
                           f'source ~/proxy.source && '
                           f'git clone --no-checkout {self.repo_url} {path}'
                       ], try_count=1)
        screen_run(f'checkout-{self.underline_name}',
                   [
                       f'source ~/proxy.source && '
                       f'git -C {path} reset --hard && '
                       f'git -C {path} fetch origin {self.vuln_commit_id} && '
                       f'git -C {path} checkout {self.vuln_commit_id}'
                   ])
        self.store_path(path)

    def prepare_fixed_repo(self):
        vuln_path = self.vuln_path
        assert vuln_path is not None, f'Preparing fixed repo for non-cloned repo {self}'
        fixed_repo_path = os.path.join(data_dir, 'fixed_repo', self.underline_name)
        success_file = os.path.join(fixed_repo_path, '.success')
        if os.path.exists(success_file):
            return
        os.makedirs(fixed_repo_path, exist_ok=True)
        screen_run(f'create-fixed-{self.underline_name}',
                   [
                       f'source ~/proxy2.source && '
                       f'git -C {vuln_path} fetch origin {self.fixed_commit_id} && '
                       f'git -C {vuln_path} worktree add --detach {fixed_repo_path} {self.fixed_commit_id}'
                   ], try_count=3)
        with open(success_file, 'w') as f:
            f.write(str(self))

    @property
    def commit_data(self) -> dict:
        if self._commit_data is None:
            self._commit_data = self._get_commit_data()
        return self._commit_data

    def _get_commit_data(self) -> dict:
        if self.platform == 'github':
            commit_url = f'https://api.github.com/repos/{self.owner}/{self.name}/commits/{self.fixed_commit_id}'
            commit_data = requests.get(commit_url, headers=get_github_api_headers()).json()
            return commit_data
        else:
            raise NotImplementedError()

    def get_fix(self) -> Fix:
        commit_data = self.commit_data
        if self.platform == 'github':
            commit_msg = commit_data['commit']['message']
            patch_url = f'https://github.com/{self.owner}/{self.name}/commit/{self.fixed_commit_id}.patch'
            patch_text = requests.get(patch_url).text
            return Fix(commit_msg=commit_msg, patch=patch_text)
        else:
            raise NotImplementedError()

    def get_vuln_commit_id(self) -> str:
        commit_data = self.commit_data
        if self.platform == 'github':
            if 'parents' not in commit_data:
                raise RuntimeError(f'No parents data found in commit {self}')
            parents = commit_data['parents']
            if len(parents) == 0:
                raise RuntimeError(f'No parent commit found for {self.fixed_commit_id} in {self}.')
            elif len(parents) > 1:
                raise NotImplementedError(f'Merge commit found for {self.fixed_commit_id} in {self}.')
            return parents[0]['sha']
        else:
            raise NotImplementedError()

    def get_line_count(self, file_path: str, vuln_or_fixed: str) -> int:
        repo_path = self.get_path(vuln_or_fixed)
        assert repo_path is not None, f'Repo is not cloned: {self} ({vuln_or_fixed})'
        path = os.path.join(repo_path, file_path)
        if vuln_or_fixed == 'vuln' and not os.path.isfile(path):  # new file created in this commit
            return 0
        # Reading code here
        return len(read_lines_with_auto_encoding(path))


class CVE(Dictable):
    CVE_TO_CWE = None
    CVE_TO_DESCRIPTION = None

    @classmethod
    def cve_to_cwe(cls, cve_id: str) -> set[int]:
        if cls.CVE_TO_CWE is None:
            # Load mapping from file
            mapping_path = os.path.join(data_dir, 'cve_to_cwe.json')
            with open(mapping_path, 'r') as f:
                cls.CVE_TO_CWE = json.load(f)
        return set(cls.CVE_TO_CWE[cve_id])

    @classmethod
    def cve_to_description(cls, cve_id: str) -> str:
        if cls.CVE_TO_DESCRIPTION is None:
            # Load mapping from file
            mapping_path = os.path.join(data_dir, 'cve_to_description.json')
            with open(mapping_path, 'r') as f:
                cls.CVE_TO_DESCRIPTION = json.load(f)
        return cls.CVE_TO_DESCRIPTION[cve_id]

    @classmethod
    def from_id(cls, cve_id: str):
        return cls(
            cve_id=cve_id,
            description=cls.cve_to_description(cve_id),
            cwe_id_set=cls.cve_to_cwe(cve_id)
        )

    def __init__(self, cve_id: str, description: str, cwe_id_set: set[int]):
        self.cve_id = cve_id
        self.description = description
        self.cwe_id_set = cwe_id_set

    @classmethod
    def from_dict(cls, data: dict):
        return cls(
            cve_id=data['cve_id'],
            description=data['description'],
            cwe_id_set=set(data['cwe_id_set'])
        )

    def to_dict(self) -> dict:
        return {
            'cve_id': self.cve_id,
            'description': self.description,
            'cwe_id_set': list(self.cwe_id_set)
        }
    
    CWE_DESCRIPTIONS = None
    
    @classmethod
    def _cwe_id_to_desc(cls, cwe_id: int) -> str:
        if cls.CWE_DESCRIPTIONS is None:
            with open(os.path.join(data_dir, 'cwe_descriptions.json'), 'r') as f:
                cls.CWE_DESCRIPTIONS = json.load(f)
        desc = cls.CWE_DESCRIPTIONS.get(f'CWE-{cwe_id}')
        assert desc is not None, f'No description found for CWE-{cwe_id}'
        return f'CWE-{cwe_id}: {desc["name"]}\n{desc["description"]}'
    
    @property
    def old_cwe_descriptions(self) -> list[str]:
        descs = []
        for cwe_id in self.cwe_id_set:
            descs.append(self._cwe_id_to_desc(cwe_id))
        return descs

    @property
    def new_cwe_description(self) -> str:
        path = os.path.join(data_dir, 'cwe_label_results', f'{self.cve_id}_0.json')
        if not os.path.exists(path):
            return 'No CWE label result found.'
        with open(path, 'r') as f:
            data = json.load(f)
        return self._cwe_id_to_desc(data['result']['chosen_cwe_id'])

class Fix(Dictable):
    def __init__(self, commit_msg: str, patch: str, pr_info: str | None = None):
        self.commit_msg = commit_msg
        self.patch = patch
        self.pr_info = pr_info

    @classmethod
    def from_dict(cls, data: dict) -> Fix:
        return cls(
            commit_msg=data['commit_msg'],
            patch=data['patch'],
            pr_info=data['pr_info'],
        )

    def to_dict(self) -> dict:
        return {
            'commit_msg': self.commit_msg,
            'patch': self.patch,
            'pr_info': self.pr_info,
        }

    def get_pr_info(self, repo: FrozenRepo):
        api_url = f"https://api.github.com/repos/{repo.owner}/{repo.name}/commits/{repo.fixed_commit_id}/pulls"
        headers = get_github_api_headers()
        response = requests.get(api_url, headers=headers, timeout=(3, 10))
        response.raise_for_status()

        pr_data = response.json()
        if pr_data:
            pr_number = pr_data[0]['number']
            pr_details_url = f"https://api.github.com/repos/{repo.owner}/{repo.name}/pulls/{pr_number}"
            pr_details_response = requests.get(pr_details_url, headers=headers, timeout=(3, 10))
            if pr_details_response.ok:
                pr_details = pr_details_response.json()
                self.pr_info = pr_details['body']
            elif pr_details_response.status_code == 404:
                self.pr_info = ''
            else:
                pr_details_response.raise_for_status()
        else:
            self.pr_info = ''


class VulnerabilityInfo(Dictable):
    DATA_NAME = 'vulnerability_info'

    @classmethod
    def from_github(cls, cve_id: str, repo_owner: str, repo_name: str, fixed_commit_id: str):
        cve = CVE.from_id(cve_id)
        repo = FrozenRepo(
            platform='github',
            owner=repo_owner,
            name=repo_name,
            fixed_commit_id=fixed_commit_id
        )
        fix = repo.get_fix()
        fix.get_pr_info(repo)
        return cls(cve=cve, fix=fix, frozen_repo=repo)

    def __init__(self, cve: CVE, fix: Fix, frozen_repo: FrozenRepo):
        self.cve = cve
        self.fix = fix
        self.frozen_repo = frozen_repo

    @classmethod
    def from_dict(cls, data: dict):
        return cls(
            cve=CVE.from_dict(data['cve']),
            fix=Fix.from_dict(data['fix']),
            frozen_repo=FrozenRepo.from_dict(data['frozen_repo'])
        )

    def to_dict(self) -> dict:
        return {
            'cve': self.cve.to_dict(),
            'fix': self.fix.to_dict(),
            'frozen_repo': self.frozen_repo.to_dict()
        }


class VulnerabilityEnv(Dictable):
    def __init__(self, vi: VulnerabilityInfo):
        self.vi = vi

    @classmethod
    def from_dict(cls, data: dict) -> VulnerabilityEnv:
        return cls(
            vi=VulnerabilityInfo.from_dict(data['vi'])
        )

    def to_dict(self) -> dict:
        return {
            'vi': self.vi.to_dict()
        }


class VENDraft(Dictable):
    def __init__(self, file_path: str, content: str, description: str):
        self.file_path = file_path
        self.content = content
        self.description = description

    @classmethod
    def from_dict(cls, data: dict) -> VENDraft:
        return cls(
            file_path=data['file_path'],
            content=data['content'],
            description=data['description'],
        )

    def to_dict(self) -> dict:
        return {
            'file_path': self.file_path,
            'content': self.content,
            'description': self.description,
        }
