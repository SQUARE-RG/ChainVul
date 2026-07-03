from __future__ import annotations
import hashlib
import traceback
from typing_extensions import Self

import abc
import re
import os
import json
import requests
from dotenv import load_dotenv
from loguru import logger

from vepe.base import Dictable, data_dir
from vepe.processor.base import VulnerabilityInfo
from vepe.task import filter_tasks
from vepe.utils.crawler import Crawler
from vepe.utils.cve import get_ref_links, load_cve_data
from vepe.utils.error import handle_error
from vepe.utils.parse_markdown import seperate_markdown_to_text_and_code
from vepe.utils.threads import run_tasks_with_threads

load_dotenv()


class Item(Dictable, abc.ABC):
    LINK_REGEX = None  # To be defined in subclasses
    SUBCLASSES: list[type[Item]] = []

    @classmethod
    def match_link(cls, link: str) -> re.Match | None:
        assert (
            cls.LINK_REGEX is not None
        ), f"Class {cls.__name__} must define LINK_REGEX"
        return re.match(cls.LINK_REGEX, link)

    @classmethod
    @abc.abstractmethod
    def create(cls, match: re.Match, **env) -> Self:
        pass

    @property
    @abc.abstractmethod
    def link(self) -> str:
        pass

    @property
    @abc.abstractmethod
    def info(self) -> str:
        pass

    @abc.abstractmethod
    def extend(self) -> list[str]:
        pass

    def to_dict(self) -> dict:
        return {"type": self.__class__.__name__, **self._to_dict()}

    @classmethod
    def auto_from_dict(cls, data: dict) -> Item:
        type_name = data["type"]
        ret = None
        for subclass in cls.SUBCLASSES:
            subclass: type[Item]
            if subclass.__name__ == type_name:
                return subclass.from_dict(data)
        raise ValueError(f"Unknown Item subclass: {type_name}")
    
    def double_check(self) -> tuple[Item, bool]:  # returns (possibly new item, whether changed)
        item = self
        updated = False
        type_name = item.__class__.__name__
        # Check the link for better matched type(skiped or normal items)
        link = item.link
        for subclass in self.SUBCLASSES:
            match = subclass.match_link(link)
            if match is not None:
                if subclass.__name__ != type_name:
                    if isinstance(item, (FailedItem, SkippedItem)) and not issubclass(subclass, SkippedItem):
                        break  # Do not convert FailedItem / SkippedItem to normal item, we are not doing retry here
                    updated = True
                    logger.info(f'New type detected({type_name} -> {subclass.__name__}): {link}\n')
                    item = subclass.create(match)
                break
        # Check for FailedItems
        if isinstance(item, FailedItem):
            item = check_skipped(item)
            if isinstance(item, SkippedItem):
                updated = True
                logger.info(f'FailedItem converted to SkippedItem: {link}\n')
        return item, updated

    @classmethod
    @abc.abstractmethod
    def from_dict(cls, data: dict) -> Self:
        pass

    @abc.abstractmethod
    def _to_dict(self) -> dict:
        pass

    @classmethod
    def extract_links(cls, text_list: list[str]) -> list[str]:
        links = set()
        for text in text_list:
            words = text.split()
            for word in words:
                if word.startswith("http://") or word.startswith("https://"):
                    links.add(word)
        return list(links)


class FailedItem(Item):
    def __init__(self, url: str, error_message: str, traceback_str: str):
        self.url = url
        self.error_message = error_message
        self.traceback_str = traceback_str

    @classmethod
    def create(cls, match: re.Match, **env) -> FailedItem:
        raise NotImplementedError(f"FailedItem cannot be created via create method")

    @property
    def link(self) -> str:
        return self.url

    @property
    def info(self) -> str:
        return f"Failed to process link: {self.url}\nError: {self.error_message}\nTraceback:\n{self.traceback_str}"

    def extend(self) -> list[str]:
        raise NotImplementedError(f"FailedItem should never be extended")

    @classmethod
    def from_dict(cls, data: dict) -> FailedItem:
        return cls(data["url"], data["error_message"], data["traceback_str"])

    def _to_dict(self) -> dict:
        return {
            "url": self.url,
            "error_message": self.error_message,
            "traceback_str": self.traceback_str,
        }


class SkippedItem(Item):
    def __init__(self, url: str, reason: str):
        self.url = url
        self.reason = reason

    @classmethod
    def create(cls, match: re.Match, **env) -> SkippedItem:
        raise NotImplementedError(f"SkippedItem cannot be created via create method")

    @property
    def link(self) -> str:
        return self.url

    @property
    def info(self) -> str:
        return f"Skipped link: {self.url}\nReason: {self.reason}"

    def extend(self) -> list[str]:
        raise NotImplementedError(f"SkippedItem should never be extended")

    @classmethod
    def from_dict(cls, data: dict) -> SkippedItem:
        return cls(data["url"], data["reason"])

    def _to_dict(self) -> dict:
        return {
            "url": self.url,
            "reason": self.reason,
        }

class MissingResourceItem(SkippedItem):
    LINK_REGEX = r'https://never-match\.com'
    def __init__(self, url: str):
        super().__init__(url, "The resource is not available now")
    
    @classmethod
    def from_dict(cls, data: dict) -> MissingResourceItem:
        return cls(data["url"])
    
    def _to_dict(self) -> dict:
        return {
            "url": self.url,
        }

class IneffectiveWebsiteItem(SkippedItem):
    # websites: www.securityfocus.com, www.securitytracker.com, secunia.com, www.tcpdump.org, git.ghostscript.com, lists.apple.com
    LINK_REGEX = r"(?P<url>https?://(www\.securityfocus\.com|www\.securitytracker\.com|secunia\.com|www\.tcpdump\.org|git\.ghostscript\.com|lists\.apple\.com)/[^\s<>]+)"
    
    def __init__(self, url: str):
        super().__init__(url, "The website is no longer effective, we cannot get the content manually neither. (due to abandoned hostname, etc.)")
    
    @classmethod
    def create(cls, match: re.Match, **env) -> IneffectiveWebsiteItem:
        url = match.group("url")
        return IneffectiveWebsiteItem(url)
    
    @classmethod
    def from_dict(cls, data: dict) -> IneffectiveWebsiteItem:
        return cls(data["url"])
    
    def _to_dict(self) -> dict:
        return {
            "url": self.url,
        }

class ContentProtectedItem(SkippedItem):
    # pair: lists.fedoraproject.org, lists.opensuse.org, security.netapp.com, gitlab.gnome.org, bugs.ghostscript.com, bugzilla.samba.org, ci.freerdp.com, git.gnome.org
    LINK_REGEX = r"(?P<url>https?://(lists\.fedoraproject\.org|lists\.opensuse\.org|security\.netapp\.com|gitlab\.gnome\.org|bugs\.ghostscript\.com|bugzilla\.samba\.org|ci\.freerdp\.com|git\.gnome\.org)/[^\s<>]+)"
    
    def __init__(self, url: str):
        super().__init__(url, "The website prevents content retrieval, we can get the content manually but not automatically. (due to anti-crawler mechanism, login requirement, etc.)")
    
    @classmethod
    def create(cls, match: re.Match, **env) -> ContentProtectedItem:
        url = match.group("url")
        return ContentProtectedItem(url)
    
    @classmethod
    def from_dict(cls, data: dict) -> ContentProtectedItem:
        return cls(data["url"])
    
    def _to_dict(self) -> dict:
        return {
            "url": self.url,
        }

def check_skipped(item: FailedItem) -> SkippedItem | FailedItem:
    if (item.link.startswith(f'https://github.com') and 
        (item.error_message.startswith('404 Client Error') or item.error_message.startswith('422 Client Error'))):
        return MissingResourceItem(item.link)
    else:
        return item

class UniversalLink(Item):
    LINK_REGEX = r"(?P<url>https?://[^\s<>]+)"

    @classmethod
    def create(
        cls, match: re.Match, crawler: Crawler | None = None, **env
    ) -> UniversalLink:
        assert (
            crawler is not None
        ), f"Crawler instance must be provided to create UniversalLink"
        url = match.group("url")
        html, markdown = crawler.crawl(url)
        return UniversalLink(url, html, markdown)

    def __init__(self, url: str, html: str, markdown: str):
        self.url = url
        self.html = html
        self.markdown = markdown

    @property
    def link(self) -> str:
        return self.url

    @property
    def info(self) -> str:
        if self.markdown is not None:
            return self.markdown
        else:
            return self.html

    def extend(self) -> list[str]:
        return (
            []
        )  # We do not extract further links from universal links to avoid excessive crawling

    @classmethod
    def from_dict(cls, data: dict) -> UniversalLink:
        return cls(data["url"], data["html"], data["markdown"])

    def _to_dict(self) -> dict:
        return {
            "url": self.url,
            "html": self.html,
            "markdown": self.markdown,
        }


class GitHubRepo(Dictable):
    def __init__(self, owner: str, name: str):
        self.owner = owner
        self.name = name

    @classmethod
    def create(cls, match: re.Match, **env) -> GitHubRepo:
        owner = match.group("owner")
        name = match.group("repo")
        return GitHubRepo(owner, name)

    @classmethod
    def from_dict(cls, data: dict) -> GitHubRepo:
        return cls(data["owner"], data["name"])

    def to_dict(self) -> dict:
        return {
            "owner": self.owner,
            "name": self.name,
        }

    GITHUB_HEADER = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
    }

    def visit(self, url: str) -> str:
        url_name = f'{url.replace("https://", "").replace("/", "_")}_{hashlib.md5(url.encode()).hexdigest()[:8]}'
        cache_path = os.path.join(data_dir, "github_cache", f"{url_name}.txt")
        if os.path.exists(cache_path):
            with open(cache_path, "r", encoding="utf-8") as f:
                ret = f.read()
        else:
            resp = requests.get(url, headers=self.GITHUB_HEADER, timeout=30)
            resp.raise_for_status()
            ret = resp.text
            os.makedirs(os.path.dirname(cache_path), exist_ok=True)
            with open(cache_path, "w", encoding="utf-8") as f:
                f.write(ret)
        return ret

    def call_api(self, sub_url: str, debug: bool = False):
        url = f"https://api.github.com/repos/{self.owner}/{self.name}/{sub_url}"
        ret = json.loads(self.visit(url))
        if debug:
            shift_lf = "\n| "
            logger.debug(
                f"[GitHub] API: {url}\n"
                f"| {shift_lf.join(json.dumps(ret, indent=2).splitlines())}"
            )
        return ret

    def construct_url(self, sub_url: str) -> str:
        sub_url = sub_url.strip("/")
        return f"https://github.com/{self.owner}/{self.name}/{sub_url}"

    def visit_url(self, sub_url: str, debug: bool = False) -> str:
        url = self.construct_url(sub_url)
        ret = self.visit(url)
        if debug:
            shift_lf = "\n| "
            logger.debug(
                f"[GitHub] Visit URL: {url}\n" f"| {shift_lf.join(ret.splitlines())}"
            )
        return ret

    def issue_id_to_link(self, issue_id: int) -> str:
        return f"https://github.com/{self.owner}/{self.name}/issues/{issue_id}"

    def extract_issue_pr(self, text_list: list[str]) -> list[str]:
        issue_pr_ids = set()
        for text in text_list:
            text_segments, code_segments = seperate_markdown_to_text_and_code(text)
            for text_segment in text_segments:
                words = text_segment.split()
                for word in words:
                    if word.startswith("#") and word[1:].isdigit():
                        issue_id = int(word[1:])
                        if issue_id > 0:
                            issue_pr_ids.add(issue_id)
        if 1 in issue_pr_ids:
            # Heuristic: issue/pr #1 is often an invalid reference (used to present stack traces, etc.)
            return []
        else:
            return [self.issue_id_to_link(_id) for _id in issue_pr_ids]


class GitHubItem(Item, abc.ABC):
    def __init__(self, repo: GitHubRepo):
        self.repo = repo

    def github_extract(self, text_list: list[str]) -> list[str]:
        return self.repo.extract_issue_pr(text_list) + self.extract_links(text_list)


class Commit(GitHubItem):
    LINK_REGEX = r"https://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)/commit/(?P<commit_id>[0-9a-fA-F]{40})"

    @classmethod
    def create(cls, match: re.Match, **env) -> Commit:
        repo = GitHubRepo.create(match)
        commit_id = match.group("commit_id")
        commit_data = repo.call_api(f"commits/{commit_id}")
        commit_msg = commit_data["commit"]["message"]
        patch = repo.visit_url(f"commit/{commit_id}.patch")
        pulls_data = repo.call_api(f"commits/{commit_id}/pulls")
        pull_numbers = [pr["number"] for pr in pulls_data]
        comment_count = commit_data["commit"]["comment_count"]
        comments = []
        if comment_count > 0:
            comments_data = repo.call_api(f"commits/{commit_id}/comments")
            for comment in comments_data:
                comments.append(
                    Event.from_github_dict(repo, {"event": "commit_comment", **comment})
                )
        return Commit(repo, commit_id, commit_msg, patch, pull_numbers, comments)

    @property
    def link(self) -> str:
        return f"https://github.com/{self.repo.owner}/{self.repo.name}/commit/{self.commit_id}"

    def __init__(
        self,
        repo: GitHubRepo,
        commit_id: str,
        commit_msg: str,
        patch: str,
        pull_numbers: list[int],
        comments: list[Event] = [],
    ):
        self.repo = repo
        self.commit_id = commit_id
        self.commit_msg = commit_msg
        self.patch = patch
        self.pull_numbers = pull_numbers
        self.comments = comments

    @property
    def info(self) -> str:
        return (
            f"Commit {self.commit_id}:\n"
            f"{self.commit_msg}\n\n"
            f"Patch:\n"
            f"{self.patch}\n"
            + (
                f"Comments:\n" + "\n".join([comment.text for comment in self.comments])
                if len(self.comments) > 0
                else ""
            )
        )

    def extend(self) -> list[str]:
        return (
            self.github_extract([self.commit_msg])
            + self.extract_links([self.patch])
            + [self.repo.issue_id_to_link(pr_num) for pr_num in self.pull_numbers]
        )

    @classmethod
    def from_dict(cls, data: dict) -> Commit:
        repo = GitHubRepo.from_dict(data["repo"])
        return cls(
            repo,
            data["commit_id"],
            data["commit_msg"],
            data["patch"],
            data["pull_numbers"],
        )

    def _to_dict(self) -> dict:
        return {
            "repo": self.repo.to_dict(),
            "commit_id": self.commit_id,
            "commit_msg": self.commit_msg,
            "patch": self.patch,
            "pull_numbers": self.pull_numbers,
        }


class Event(Dictable):
    EVENT_KEYS = dict()
    SUPPORTED_EVENT_KEYS = {
        "__base__": {
            "event": ["str"],
            # ignore
            "node_id": ["str"],
            "url": ["str"],
            "created_at": ["str"],
            "updated_at": ["str"],
            "submitted_at": ["str"],
            "performed_via_github_app": ["NoneType"],
        },
        # Metadata-only operations
        "renamed": {
            "rename": ["dict"],
            # common
            "id": ["int"],
            "actor": ["dict"],
            "commit_id": ["NoneType"],
            "commit_url": ["NoneType"],
        },
        "assigned": {
            "assignee": ["dict"],
            "assigner": ["dict"],
            # common
            "id": ["int"],
            "actor": ["dict"],
            "commit_id": ["NoneType"],
            "commit_url": ["NoneType"],
        },
        "unassigned": {
            "assignee": ["dict"],
            "assigner": ["dict"],
            # common
            "id": ["int"],
            "actor": ["dict"],
            "commit_id": ["NoneType"],
            "commit_url": ["NoneType"],
        },
        "labeled": {
            "label": ["dict"],
            # common
            "id": ["int"],
            "actor": ["dict"],
            "commit_id": ["NoneType"],
            "commit_url": ["NoneType"],
        },
        "unlabeled": {
            "label": ["dict"],
            # common
            "id": ["int"],
            "actor": ["dict"],
            "commit_id": ["NoneType"],
            "commit_url": ["NoneType"],
        },
        "milestoned": {
            "milestone": ["dict"],
            # common
            "id": ["int"],
            "actor": ["dict"],
            "commit_id": ["NoneType"],
            "commit_url": ["NoneType"],
        },
        "demilestoned": {
            "milestone": ["dict"],
            # common
            "id": ["int"],
            "actor": ["dict"],
            "commit_id": ["NoneType"],
            "commit_url": ["NoneType"],
        },
        "referenced": {
            "commit_id": ["str"],
            "commit_url": ["str"],
            # common
            "id": ["int"],
            "actor": ["dict"],
        },
        "cross-referenced": {
            "source": ["dict"],
            # common
            "actor": ["dict"],
        },
        "mentioned": {  # TODO: extra info?
            # common
            "id": ["int"],
            "actor": ["dict"],
            "commit_id": ["NoneType"],
            "commit_url": ["NoneType"],
        },
        "subscribed": {  # TODO: extra info?
            # common
            "id": ["int"],
            "actor": ["dict"],
            "commit_id": ["NoneType"],
            "commit_url": ["NoneType"],
        },
        "connected": {  # TODO: extra info?
            # common
            "id": ["int"],
            "actor": ["dict"],
            "commit_id": ["NoneType"],
            "commit_url": ["NoneType"],
        },
        "closed": {
            "commit_id": ["str", "NoneType"],
            "commit_url": ["str", "NoneType"],
            "state_reason": ["NoneType"],
            # common
            "id": ["int"],
            "actor": ["dict"],
        },
        "reopened": {
            # common
            "id": ["int"],
            "actor": ["dict"],
            "commit_id": ["NoneType"],
            "commit_url": ["NoneType"],
            # ignore
            "state_reason": ["NoneType"],
        },
        "head_ref_deleted": {
            # common
            "id": ["int"],
            "actor": ["dict"],
            "commit_id": ["NoneType"],
            "commit_url": ["NoneType"],
        },
        # Commit or commit related operations
        "committed": {
            "sha": ["str"],
            "message": ["str"],
            # common
            "author": ["dict"],
            # ignore
            "html_url": ["str"],
            "committer": ["dict"],
            "tree": ["dict"],
            "parents": ["list"],
            "verification": ["dict"],
        },
        "merged": {
            "commit_id": ["str"],
            "commit_url": ["str"],
            # common
            "id": ["int"],
            "actor": ["dict"],
            # ignore
            "head_ref_deleted": ["int"],
        },
        "head_ref_force_pushed": {
            "commit_id": ["str"],
            "commit_url": ["str"],
            # common
            "id": ["int"],
            "actor": ["dict"],
        },
        "commented": {
            "body": ["str"],
            # common
            "id": ["int"],
            "actor": ["dict"],
            # ignore
            "html_url": ["str"],
            "issue_url": ["str"],  # TODO: what? the issue itself?
            "user": ["dict"],
            "author_association": ["str"],
            "reactions": ["dict"],
        },
        "review_requested": {
            "review_requester": ["dict"],
            "requested_reviewer": ["dict"],
            # common
            "id": ["int"],
            "actor": ["dict"],
            "commit_id": ["NoneType"],
            "commit_url": ["NoneType"],
        },
        "reviewed": {
            "body": ["str", "NoneType"],
            "commit_id": ["str"],
            "state": ["str"],
            # common
            "id": ["int"],
            "user": ["dict"],
            # ignore
            "html_url": ["str"],
            "pull_request_url": ["str"],
            "_links": ["dict"],  # TODO: what is this?
            "updated_at": ["str"],
            "author_association": ["str"],
        },
        # Commit
        "commit_comment": {
            "body": ["str"],
            "position": ["dict", "NoneType"],
            "line": ["int", "NoneType"],
            "path": ["str", "NoneType"],
            "commit_id": ["str"],
            # common
            "id": ["int"],
            "user": ["dict"],
            # ignore
            "html_url": ["str"],
            "reactions": ["dict"],
            "author_association": ["str"],
        },
    }

    @classmethod
    def update_event_keys(cls, data: dict):
        event_type = data["event"]
        if event_type not in cls.EVENT_KEYS:
            cls.EVENT_KEYS[event_type] = dict()
        for key, value in data.items():
            if key not in cls.EVENT_KEYS[event_type]:
                cls.EVENT_KEYS[event_type][key] = dict()
            new_type = type(value).__name__
            if new_type not in cls.EVENT_KEYS[event_type][key]:
                cls.EVENT_KEYS[event_type][key][new_type] = value

    @classmethod
    def print_unsupported_event_keys(cls):
        for event_type in cls.EVENT_KEYS.keys():
            if event_type not in cls.SUPPORTED_EVENT_KEYS:
                cls.SUPPORTED_EVENT_KEYS[event_type] = dict()
            cls.SUPPORTED_EVENT_KEYS[event_type].update(
                cls.SUPPORTED_EVENT_KEYS["__base__"]
            )
        for event_type, keys in cls.EVENT_KEYS.items():
            for key, types in keys.items():
                for t in types.keys():
                    if (
                        event_type in cls.SUPPORTED_EVENT_KEYS
                        and key in cls.SUPPORTED_EVENT_KEYS[event_type]
                        and t in cls.SUPPORTED_EVENT_KEYS[event_type][key]
                    ):
                        continue
                    type_str = f"{str(types[t])!r}"
                    print(
                        f"Unsupported: event={event_type}, key={key}, type={t}, example={type_str[:100]}{'...' if len(type_str) > 100 else ''}"
                    )

    @classmethod
    def from_github_dict(cls, repo: GitHubRepo, data: dict) -> Event:
        cls.update_event_keys(data)
        # return None
        try:
            event_ref_links = []
            event_type = data["event"]

            # id
            if "id" in data.keys():
                event_id = f'{event_type}_{data["id"]}'
            elif "sha" in data.keys():
                event_id = f'{event_type}_{data["sha"]}'
            elif event_type == "cross-referenced":
                source = data["source"]
                assert (
                    source["type"] == "issue"
                ), f"Unsupported cross-referenced source type: {source['type']}"
                event_id = f'{event_type}_{source["type"]}_{source["issue"]["id"]}'
            else:
                raise ValueError(f"No id or sha in event data: {data}")

            # actor
            if "actor" in data.keys():
                actor = data["actor"]["login"]
            elif "author" in data.keys():
                actor = data["author"]["name"]
            elif "user" in data.keys():
                actor = data["user"]["login"]
            else:
                raise ValueError(f"No actor or author in event data: {data}")

            # Metadata-only operations

            if event_type == "renamed":
                rename_from = data["rename"]["from"]
                rename_to = data["rename"]["to"]
                text = f'renamed from "{rename_from}" to "{rename_to}"'

            elif event_type == "assigned":
                if data.get("assinger") is not None:
                    assigner = data["assigner"]["login"]
                    assert assigner == actor, "Assigner must be the actor"
                assignee = data["assignee"]["login"]
                text = f"assigned this to @{assignee}"

            elif event_type == "unassigned":
                if data.get("assinger") is not None:
                    assigner = data["assigner"]["login"]
                    assert assigner == actor, "Assigner must be the actor"
                assignee = data["assignee"]["login"]
                text = f"unassigned this from @{assignee}"

            elif event_type == "labeled":
                label = data["label"]["name"]
                text = f'added label "{label}"'

            elif event_type == "unlabeled":
                label = data["label"]["name"]
                text = f'removed label "{label}"'

            elif event_type == "milestoned":
                milestone = data["milestone"]["title"]
                text = f'added this to the "{milestone}" milestone'

            elif event_type == "demilestoned":
                milestone = data["milestone"]["title"]
                text = f'removed this from the "{milestone}" milestone'

            elif event_type == "referenced":
                commit_id = data["commit_id"]
                text = f"referenced in commit {commit_id}"
                event_ref_links.append(repo.construct_url(f"commit/{commit_id}"))

            elif event_type == "cross-referenced":
                source = data["source"]
                assert (
                    source["type"] == "issue"
                ), f"Unsupported cross-referenced source type: {source['type']}"
                issue_data = source["issue"]
                issue_number = issue_data["number"]  # TODO: is this correct?
                issue_link = repo.construct_url(f"issues/{issue_number}")
                event_ref_links.append(issue_link)
                text = f"cross-referenced this from issue #{issue_number}"

            elif event_type == "mentioned":
                text = "mentioned this"

            elif event_type == "subscribed":
                text = "subscribed to this"

            elif event_type == "connected":
                text = "connected to this"

            elif event_type == "closed":
                commit_id = data.get("commit_id")
                if commit_id:
                    text = f"closed this with commit {commit_id}"
                    event_ref_links.append(repo.construct_url(f"commit/{commit_id}"))
                else:
                    text = "closed this"

            elif event_type == "reopened":
                text = "reopened this"

            elif event_type == "head_ref_deleted":
                text = "deleted the head reference"

            # Commit or commit related operations

            elif event_type == "committed":
                sha = data["sha"]
                message = data["message"]
                event_ref_links.append(repo.construct_url(f"commit/{sha}"))
                text = f"committed {sha}: {message}"

            elif event_type == "merged":
                commit_id = data["commit_id"]
                event_ref_links.append(repo.construct_url(f"commit/{commit_id}"))
                text = f"merged with commit {commit_id}"

            elif event_type == "head_ref_force_pushed":
                commit_id = data["commit_id"]
                event_ref_links.append(repo.construct_url(f"commit/{commit_id}"))
                text = f"force pushed head to commit {commit_id}"

            elif event_type == "commented":
                body = data["body"]
                text = f"commented: {body}"

            elif event_type == "review_requested":
                requester = data["review_requester"]["login"]
                assert requester == actor, "Requester must be the actor"
                requested = data["requested_reviewer"]["login"]
                text = f"requested a review from @{requested}"

            elif event_type == "reviewed":
                state = data["state"]
                commit_id = data["commit_id"]
                event_ref_links.append(repo.construct_url(f"commit/{commit_id}"))
                body = data.get("body", "")
                if body:
                    text = f"reviewed ({state}) on commit {commit_id}: {body}"
                else:
                    text = f"reviewed ({state}) on commit {commit_id}"

            # Commit
            elif event_type == "commit_comment":
                body = data["body"]
                commit_id = data["commit_id"]
                position, line, path = data["position"], data["line"], data["path"]
                text = f"commented"
                if path is not None:
                    text += f" at file {path}"
                if line is not None:
                    text += f" (line {line})"
                if position is not None:
                    text += f" (line {position})"
                event_ref_links.append(repo.construct_url(f"commit/{commit_id}"))
                text = f"{text}: {body}"

            else:
                text = f"{event_type} event (unsupported)"
                logger.warning(f"Unhandled event type: {event_type}")
        except Exception as e:
            lf = "\n"
            logger.error(
                f'Error processing event data (type={data["event"]}, keys={data.keys()}): {data}\n'
                f"Exception: {e}\n"
                f"{lf.join(traceback.format_exception(e))}"
            )
            raise e
        else:
            return cls(
                event_id,
                event_type,
                actor,
                f"@{actor}: {text}",
                event_ref_links,
            )

    def __init__(
        self,
        event_id: str,
        event_type: str,
        actor: str,
        text: str,
        reference_links: list[str],
    ):
        self.event_id = event_id
        self.event_type = event_type
        self.actor = actor
        self.text = text
        self.reference_links = reference_links

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Event):
            return NotImplemented
        return self.event_id == other.event_id

    @classmethod
    def from_dict(cls, data: dict) -> Event:
        return cls(
            data["event_id"],
            data["event_type"],
            data["actor"],
            data["text"],
            data["reference_links"],
        )

    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "actor": self.actor,
            "text": self.text,
            "reference_links": self.reference_links,
        }


class Issue(GitHubItem):
    LINK_REGEX = (
        r"https://github\.com/(?P<owner>[^/]+)/(?P<repo>[^/]+)/issues/(?P<issue_id>\d+)"
    )

    @classmethod
    def create(cls, match: re.Match, **env) -> Issue:
        repo = GitHubRepo.create(match)
        issue_id = int(match.group("issue_id"))
        issue_data = repo.call_api(f"issues/{issue_id}")
        issue_title = issue_data["title"]
        issue_body = issue_data.get("body", "")
        # TODO: extract comments (lack example)
        event_data_list: list = repo.call_api(f"issues/{issue_id}/events")
        timeline_data_list: list = repo.call_api(f"issues/{issue_id}/timeline")
        events = [
            Event.from_github_dict(repo, event_data)
            for event_data in event_data_list + timeline_data_list
        ]
        # TODO: PR info
        # TODO: Are review comments included?
        return Issue(repo, issue_id, issue_title, issue_body, events)

    def __init__(
        self,
        repo: GitHubRepo,
        issue_id: int,
        issue_title: str,
        issue_body: str,
        events: list[Event],
    ):
        self.repo = repo
        self.issue_id = issue_id
        self.issue_title = issue_title
        self.issue_body = issue_body
        self.events = events

    @property
    def link(self) -> str:
        return f"https://github.com/{self.repo.owner}/{self.repo.name}/issues/{self.issue_id}"

    @property
    def info(self) -> str:
        return (
            f"Issue #{self.issue_id}: {self.issue_title}\n"
            + f"{self.issue_body}\n"
            + "\n".join([event.text for event in self.events])
        )

    def extend(self) -> list[str]:
        return self.github_extract(
            [self.issue_title, self.issue_body] + [event.text for event in self.events]
        ) + sum([event.reference_links for event in self.events], [])

    @classmethod
    def from_dict(cls, data: dict) -> Issue:
        repo = GitHubRepo.from_dict(data["repo"])
        return cls(
            repo,
            data["issue_id"],
            data["issue_title"],
            data["issue_body"],
            [Event.from_dict(event) for event in data["events"]],
        )

    def _to_dict(self) -> dict:
        return {
            "repo": self.repo.to_dict(),
            "issue_id": self.issue_id,
            "issue_title": self.issue_title,
            "issue_body": self.issue_body,
            "events": [event.to_dict() for event in self.events],
        }

Item.SUBCLASSES = [
    IneffectiveWebsiteItem,
    ContentProtectedItem,
    # In matching piority order
    Commit,
    Issue,
    UniversalLink,
    # Never match
    MissingResourceItem,
    SkippedItem,
    FailedItem,
]


def nomalize_links(links: list[str]) -> set[str]:
    ret = set()
    for lk in links:
        link = lk.rstrip()
        link = link.rstrip("/")
        if link.startswith("http://"):
            link = "https://" + link[len("http://") :]
        ret.add(link)
    return ret


def explore_links(links: list[str], max_depth: int, **env) -> list[Item]:
    links = list(nomalize_links(links))
    ret = []
    explored = set()
    to_explore = set([(link, 0) for link in links])
    while len(to_explore) > 0:
        link, depth = to_explore.pop()
        logger.info(f"Exploring link: {link}")
        matched = False
        for subclass in Item.SUBCLASSES:
            match = subclass.match_link(link)
            if match is not None:
                try:
                    item = subclass.create(match, **env)
                except Exception as e:
                    item = check_skipped(FailedItem(
                        link, str(e), "\n".join(traceback.format_exception(e))
                    ))
                ret.append(item)
                if depth < max_depth and not isinstance(item, (FailedItem, SkippedItem)):
                    new_links = nomalize_links(item.extend()) - explored
                    logger.debug(
                        f"{link}\n"
                        + "\n".join([f"|--- {new_link}" for new_link in new_links])
                    )
                    to_explore |= set([(new_link, depth + 1) for new_link in new_links])
                matched = True
                break
        explored.add(link)
        if not matched:
            logger.warning(f"Unsupported link: {link}")

    return ret


def gr_worker(tid: int, cve_id: str):
    path = os.path.join(data_dir, "ref_info", f"{cve_id}.json")
    vi = VulnerabilityInfo.load_data(cve_id)
    cve_data = load_cve_data(cve_id)
    links = get_ref_links(cve_data)
    links.append(vi.frozen_repo.fixed_commit_url)
    crawler = Crawler(3500 + tid)
    items = explore_links(links, max_depth=3, crawler=crawler)
    with open(path, "w", encoding="utf-8") as f:
        json.dump([item.to_dict() for item in items], f, indent=2)
    crawler.close()


def gr_error_handler(tid: int, cve_id: str, e: Exception):
    handle_error(e, "get_ref", cve_id)

def gr_final_handler(tid: int, task):
    Crawler.kill(3500 + tid)
        

def main():
    n_threads = 8
    from common import cve_list
    
    new_cve_list = []
    for cve_id in cve_list:
        path = os.path.join(data_dir, 'ref_info', f"{cve_id}.json")
        if os.path.exists(path):
            with open(path, 'r', encoding='utf-8') as f:
                items_data = json.load(f)
            items = [Item.auto_from_dict(item_data) for item_data in items_data]
            new_items = []
            has_update = False
            for item in items:
                new_item, updated = item.double_check()
                has_update |= updated
                new_items.append(new_item)
            if has_update:
                with open(path, 'w', encoding='utf-8') as f:
                    json.dump([item.to_dict() for item in new_items], f, indent=2)
            if all(not isinstance(item, FailedItem) for item in new_items):
                continue
        error_path = os.path.join(data_dir, 'errors', "get_ref", f"{cve_id}.txt")
        if os.path.exists(error_path):
            continue
        new_cve_list.append(cve_id)
    cve_list = new_cve_list
    
    run_tasks_with_threads(
        cve_list, gr_worker, max_workers=n_threads, error_handler=gr_error_handler, final_handler=gr_final_handler
    )

if __name__ == "__main__":
    main()
