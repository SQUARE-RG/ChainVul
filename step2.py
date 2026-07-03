from __future__ import annotations

from datetime import datetime
import json
import os
import shutil
from typing import Iterable, List, Tuple, Optional

from loguru import logger
from tqdm import tqdm

from common import SERVICE_MODELS
from step1 import VEN, Step1, invoke_llm_json, safe_json_extract
from vepe.base import (
    data_dir,
    Dictable,
    read_lines_with_auto_encoding,
    read_text_with_auto_encoding,
)
from vepe.process import LLMCostRecorder, Process
from vepe.processor.base import FrozenRepo, VulnerabilityInfo
from vepe.static.joern import Joern
from vepe.utils.error import handle_error
from vepe.utils.tree_sitter_partition import (
    TreeSitterPartitionError,
    CodeSegment,
    find_overlapping_components_detail_in_file,
)


def _normalize_kind(kind: str | None) -> str:
    if kind == 'function':
        return 'function'
    if kind is None or kind == '' or kind == 'unknown':
        return 'unknown'
    return 'non-function'


def _merge_kind(left: str, right: str) -> str:
    if left == right:
        return left
    known = {left, right} - {'unknown'}
    if len(known) == 1:
        return next(iter(known))
    if len(known) > 1:
        return 'non-function'
    return 'unknown'


class CodeZone(Dictable):
    def __init__(
        self,
        repo: FrozenRepo,
        vuln_or_fixed: str,
        file_path: str,
        start_line: int,
        end_line: int,
        start_column: int,
        end_column: int,
        code_snippet: str | None = None,
        kind: str = 'unknown',
    ):
        assert start_line <= end_line, f"Invalid line range: {start_line} > {end_line}"
        self.repo = repo
        assert vuln_or_fixed in ["vuln", "fixed"]
        self.vuln_or_fixed = vuln_or_fixed
        self.file_path = file_path
        self.start_line = start_line
        self.end_line = end_line
        self.start_column = start_column
        self.end_column = end_column
        self._code_snippet: str | None = code_snippet
        self.kind: str = _normalize_kind(kind)

    @classmethod
    def from_dict(cls, d: dict) -> CodeZone:
        return cls(
            repo=FrozenRepo.from_dict(d["repo"]),
            vuln_or_fixed=d["vuln_or_fixed"],
            file_path=d["file_path"],
            start_line=d["start_line"],
            end_line=d["end_line"],
            start_column=d["start_column"],
            end_column=d["end_column"],
            code_snippet=d.get("code_snippet", None),
            kind=d.get('kind', 'unknown'),
        )

    def to_dict(self) -> dict:
        return {
            "repo": self.repo.to_dict(),
            "vuln_or_fixed": self.vuln_or_fixed,
            "file_path": self.file_path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "start_column": self.start_column,
            "end_column": self.end_column,
            "code_snippet": self._code_snippet,
            "kind": self.kind,
        }

    def __hash__(self) -> int:
        return hash(
            (
                self.repo.underline_name,
                self.vuln_or_fixed,
                self.file_path,
                self.start_line,
                self.end_line,
                self.start_column,
                self.end_column,
            )
        )

    def __eq__(self, value: object) -> bool:
        return hash(self) == hash(value)
    
    def __lt__(self, other: CodeZone) -> bool:
        assert all([
            self.repo.underline_name == other.repo.underline_name,
            self.vuln_or_fixed == other.vuln_or_fixed,
        ])
        return (
            (self.file_path, self.start_line, self.start_column, self.end_line, self.end_column)
            < (other.file_path, other.start_line, other.start_column, other.end_line, other.end_column)
        )

    def overlaps(self, other: CodeZone) -> bool:
        assert (
            self.repo.underline_name == other.repo.underline_name
        ), "Cannot compare CodeZones from different repos"
        assert (
            self.vuln_or_fixed == other.vuln_or_fixed
        ), "Cannot compare CodeZones with different vuln_or_fixed"

        if self.file_path != other.file_path:
            return False

        inter_start = max(self.start_line, other.start_line)
        inter_end = min(self.end_line, other.end_line)
        if inter_start > inter_end:
            return False

        if inter_start < inter_end:
            return True

        line = inter_start

        def cols_on_line(zone: CodeZone, line: int):
            inf = float("inf")
            if zone.start_line == zone.end_line == line:
                return zone.start_column, zone.end_column
            if line == zone.start_line:
                return zone.start_column, inf
            if line == zone.end_line:
                return 0, zone.end_column
            return 0, inf

        a_start, a_end = cols_on_line(self, line)
        b_start, b_end = cols_on_line(other, line)

        return (a_start <= b_end) and (b_start <= a_end)

    @property
    def code_snippet(self) -> str:
        if self._code_snippet is not None:
            ret = self._code_snippet
        else:
            repo_path = self.repo.get_path(self.vuln_or_fixed)
            assert (
                repo_path is not None
            ), f"Repo path is None for {self.repo} ({self.vuln_or_fixed})"
            abs_path = os.path.join(repo_path, self.file_path)
            # Reading code here
            lines = read_lines_with_auto_encoding(abs_path)
            # Extract lines from start_line to end_line (1-based)
            snippet_lines = lines[self.start_line - 1 : self.end_line]
            if self.start_line == self.end_line:
                ret = snippet_lines[0][self.start_column - 1 : self.end_column]
            else:
                snippet_lines[0] = snippet_lines[0][
                    self.start_column - 1 :
                ]  # Adjust start column
                snippet_lines[-1] = snippet_lines[-1][
                    : self.end_column
                ]  # Adjust end column
                ret = "".join(snippet_lines)
            self._code_snippet = ret
        return ret

    def __str__(self) -> str:
        return f"<CodeZone({self.vuln_or_fixed}) {self.file_path} {self.start_line}:{self.start_column}-{self.end_line}:{self.end_column}>"

    @property
    def full_str(self) -> str:
        return (
            f"{str(self)}\n"
            + "-" * 50
            + "\n"
            + f"{self.code_snippet}\n"
            + "-" * 50
            + "\n"
        )

    def markdown_str(self, zone_id: int) -> str:
        return f"Zone#{zone_id} {str(self)[1:-1]}\n" f"```c++\n" f"{self.code_snippet}\n" f"```\n"


def _copy_zone(zone: CodeZone) -> CodeZone:
    return CodeZone(
        repo=zone.repo,
        vuln_or_fixed=zone.vuln_or_fixed,
        file_path=zone.file_path,
        start_line=zone.start_line,
        end_line=zone.end_line,
        start_column=zone.start_column,
        end_column=zone.end_column,
        code_snippet=zone._code_snippet,
        kind=zone.kind,
    )


def _merge_two_zones(left: CodeZone, right: CodeZone) -> CodeZone:
    assert left.repo.underline_name == right.repo.underline_name
    assert left.vuln_or_fixed == right.vuln_or_fixed
    assert left.file_path == right.file_path

    if (left.start_line, left.start_column) <= (right.start_line, right.start_column):
        start_line = left.start_line
        start_column = left.start_column
    else:
        start_line = right.start_line
        start_column = right.start_column

    if (left.end_line, left.end_column) >= (right.end_line, right.end_column):
        end_line = left.end_line
        end_column = left.end_column
    else:
        end_line = right.end_line
        end_column = right.end_column

    merged_kind = _merge_kind(left.kind, right.kind)

    return CodeZone(
        repo=left.repo,
        vuln_or_fixed=left.vuln_or_fixed,
        file_path=left.file_path,
        start_line=start_line,
        end_line=end_line,
        start_column=start_column,
        end_column=end_column,
        kind=merged_kind,
    )


def merge_overlapping_zones(zones: Iterable[CodeZone]) -> List[CodeZone]:
    zone_list = sorted(
        list(set(zones)),
        key=lambda z: (
            z.repo.underline_name,
            z.vuln_or_fixed,
            z.file_path,
            z.start_line,
            z.start_column,
            z.end_line,
            z.end_column,
        ),
    )
    if not zone_list:
        return []

    merged: List[CodeZone] = []
    for zone in zone_list:
        if not merged:
            merged.append(_copy_zone(zone))
            continue

        last = merged[-1]
        same_bucket = (
            last.repo.underline_name == zone.repo.underline_name
            and last.vuln_or_fixed == zone.vuln_or_fixed
            and last.file_path == zone.file_path
        )
        if same_bucket and last.overlaps(zone):
            merged[-1] = _merge_two_zones(last, zone)
        else:
            merged.append(_copy_zone(zone))

    return merged


class TriggerChain:
    def __init__(
        self, 
        name: str,
        description: str,
        ven_list: list[VEN],
        cz_list: list[CodeZone]
    ) -> None:
        assert len(ven_list) == len(cz_list)
        self.name = name
        self.description = description
        self.ven_list = ven_list
        self.cz_list = cz_list
    
    def __len__(self):
        return len(self.ven_list)
    
    @classmethod
    def load_cve_chain(cls, task_id: str) -> TriggerChain:
        step1_result_path = os.path.join(data_dir, 'step1_results', f'{task_id}.json')
        with open(step1_result_path, 'r') as f:
            step1_result = json.load(f)
        step2_result_path = os.path.join(data_dir, 'step2_results', f'{task_id}.json')
        with open(step2_result_path, 'r') as f:
            step2_result = json.load(f)
        cve_id, it = task_id.split('_')
        vi = VulnerabilityInfo.load_data(cve_id)
        return TriggerChain(
            name='CVE',
            description=vi.cve.description,
            ven_list=[VEN.from_dict(ven_d) for ven_d in step1_result],
            cz_list=[CodeZone.from_dict(cz_d) for cz_d in step2_result]
        )
    
    @classmethod
    def from_vuln_dict(cls, vuln: dict, name: str = 'Untitled detected') -> None:
        return TriggerChain(
            name=name,
            description=vuln['explanation'],
            ven_list=[VEN.from_dict(ven_d) for ven_d in vuln['evidence_chain']], 
            cz_list=[CodeZone.from_dict(cz_d) for cz_d in vuln['located_evidence_chain']]
        )
    
    def format(self) -> str:
        cve_chain = []
        for i, (ven, cz) in enumerate(zip(self.ven_list, self.cz_list), start=1):
            node = f'=== VEN {i} {format_ven_label(ven)} ===\n'
            node += f'{format_ven_metadata(ven)}\n'
            node += f'{ven.contribution}\n'
            node += f'{format_code_zone(cz)}\n'
            cve_chain.append(node)
        cve_chain_str = f'\n[Description]\n{self.description}\n'
        # cve_chain_str += f'\n[{self.name} VEN Summary]\n{summarize_ven_types(self.ven_list)}\n'
        cve_chain_str += f'\n[Trigger Chain]\n' + '\n'.join(cve_chain)
        return cve_chain_str


def find_elements_between_lines(
    script_name: str, joern: Joern, file_path: str, line_start: int, line_end: int
) -> set[CodeZone]:
    ret = set()
    result_json = joern.query_script(
        script_name, filename=file_path, line_start=line_start, line_end=line_end
    )
    for node in result_json:
        code = node["code"]
        sl, sc = node["lineNumber"], node["columnNumber"]
        if "lineNumberEnd" in node and "columnNumberEnd" in node:
            el, ec = node["lineNumberEnd"], node["columnNumberEnd"]
        else:
            if code in ["<global>"] or code.endswith("..."):
                logger.warning(
                    (
                        f"Unusual code without end position:\n"
                        f"code={code}\n,"
                        f"node_keys={node.keys()}\n"
                    )
                )
            line_count = code.count("\n") + 1
            if line_count == 1:
                el = sl
                ec = sc + len(code)
            else:
                el = sl + line_count
                ec = len(code.split("\n")[-1])
        ret.add(
            CodeZone(
                repo=joern.repo,
                vuln_or_fixed=joern.vuln_or_fixed,
                file_path=file_path,
                start_line=sl,
                end_line=el,
                start_column=sc,
                end_column=ec,
            )
        )
    return ret


def find_overlapping_elements(
    script_name: str, joern: Joern, zone: CodeZone
) -> set[CodeZone]:
    ret = set()
    nodes = find_elements_between_lines(
        script_name=script_name,
        joern=joern,
        file_path=zone.file_path,
        line_start=zone.start_line,
        line_end=zone.end_line,
    )
    for node in nodes:
        if zone.overlaps(node):
            ret.add(node)
    return ret


def find_overlapping_cfg_nodes(joern: Joern, zone: CodeZone) -> set[CodeZone]:
    return find_overlapping_elements(
        script_name="list_cfg_nodes",
        joern=joern,
        zone=zone,
    )


def find_overlapping_components(
    zone: CodeZone,
    vuln_or_fixed: str,
    selected_segments_out: Optional[List[Tuple[str, CodeSegment]]] = None,
) -> set[CodeZone]:
    repo_path = zone.repo.get_path(vuln_or_fixed)

    abs_path = os.path.join(repo_path, zone.file_path)
    if not os.path.isfile(abs_path):
        raise FileNotFoundError(f"File not found for partitioning: {abs_path}")

    try:
        seg, selected_segments = find_overlapping_components_detail_in_file(
            file_path=abs_path,
            start_line=zone.start_line,
            end_line=zone.end_line,
            start_column=zone.start_column,
            end_column=zone.end_column,
        )
    except TreeSitterPartitionError as e:
        logger.warning(f'Ignore zone because of partition error: {e}')
        return set()

    if selected_segments_out is not None:
        selected_segments_out.extend((zone.file_path, seg) for seg in selected_segments)

    start_col = max(1, seg.start_column)
    end_col = max(start_col, seg.end_column)
    return set([CodeZone(
        repo=zone.repo,
        vuln_or_fixed=vuln_or_fixed,
        file_path=zone.file_path,
        start_line=seg.start_line,
        end_line=seg.end_line,
        start_column=start_col,
        end_column=end_col,
        kind=_normalize_kind(getattr(seg, 'kind', 'unknown')),
    )])

def _normalize_line(line: str) -> str:
    # Ignore spaces and tabs, keep other characters including punctuation and letters
    # Strip trailing CR/LF
    return line.replace(" ", "").replace("\t", "").rstrip("\r")


def _normalize_lines(text: str) -> List[str]:
    # Split into lines and normalize each line
    return [_normalize_line(l) for l in text.split('\n')]


def _read_text_file(path: str) -> Optional[str]:
    try:
        # Reading code here
        text = read_text_with_auto_encoding(path)
        # Heuristic: skip binary-like content containing null chars
        if "\x00" in text:
            return None
        return text
    except (OSError, IOError, Exception):
        return None


def _find_matches_in_text(
    file_norm_lines: list[str], snippet_lines_norm: List[str]
) -> List[Tuple[int, int]]:
    """
    Return list of (start_line, end_line) (1-based) where snippet_lines_norm matches in file_text.

    Matching after normalization:
    - Single-line snippet: exact line equality.
    - Multi-line snippet:
      - first line: file line endswith snippet first line
      - middle lines: exact line equality
      - last line: file line startswith snippet last line
    """
    matches: List[Tuple[int, int]] = []
    k = len(snippet_lines_norm)
    if k == 0:
        return matches

    # Sliding window match
    for i in range(0, len(file_norm_lines) - k + 1):
        if k == 1:
            ok = file_norm_lines[i] == snippet_lines_norm[0]
        else:
            ok = file_norm_lines[i].endswith(snippet_lines_norm[0])
            if ok:
                for j in range(1, k - 1):
                    if file_norm_lines[i + j] != snippet_lines_norm[j]:
                        ok = False
                        break
            if ok:
                ok = file_norm_lines[i + k - 1].startswith(snippet_lines_norm[-1])
        if ok:
            # Lines are 1-based
            matches.append((i + 1, i + k))
    return matches


def _score_candidate(
    ven: VEN,
    repo_path: str,
    candidate_abs_path: str,
    start_line: int,
) -> Tuple[int, int, int]:
    """
    Scoring: lower is better.
    - file_path_score: 0 if exact match to ven.file_path (relative), 10 if endswith, 100 otherwise
    - line_distance: abs difference to ven.start_line_number if provided (>0), else 0
    - path_len: shorter relative path preferred (tie-breaker)
    """
    rel_path = os.path.relpath(candidate_abs_path, repo_path)
    file_path_score = 100
    if isinstance(ven.file_path, str) and ven.file_path:
        # Normalize separators for comparison
        ven_rel = ven.file_path.replace("\\", "/")
        rel_norm = rel_path.replace("\\", "/")
        if rel_norm == ven_rel:
            file_path_score = 0
        elif rel_norm.endswith(ven_rel):
            file_path_score = 10
        else:
            # Also allow endswith without dir normalization
            if rel_path.endswith(ven.file_path):
                file_path_score = 10
    else:
        file_path_score = 50  # neutral if no file_path hint

    line_distance = 0
    if (
        hasattr(ven, "start_line_number")
        and isinstance(ven.start_line_number, int)
        and ven.start_line_number > 0
    ):
        line_distance = abs(start_line - ven.start_line_number)

    path_len = len(rel_path)
    return (file_path_score, line_distance, path_len)


def _search_in_file(
    code_snippet: str, target_abs_path: str
) -> List[Tuple[str, int, int]]:
    """
    Search snippet in a specific file. Returns list of candidates:
    (absolute_path, start_line, end_line)
    """
    text = _read_text_file(target_abs_path)
    if text is None:
        return []

    snippet_norm_lines = _normalize_lines(code_snippet.rstrip())
    if not snippet_norm_lines:
        return []
    
    text_norm_lines = _normalize_lines(text)
    matches = _find_matches_in_text(text_norm_lines, snippet_norm_lines)
    return [(target_abs_path, s, e) for (s, e) in matches]


def _find_columns(
    file_path: str, start_line: int, end_line: int, content: str
) -> tuple[int, int]:
    # Read file (must succeed)
    text = _read_text_file(file_path)
    lines = text.split('\n')
    assert 1 <= start_line <= len(lines), f"start_line {start_line} out of range in file {file_path}"
    assert 1 <= end_line <= len(lines), f"end_line {end_line} out of range in file {file_path}"
    first_line = lines[start_line - 1]
    last_line = lines[end_line - 1]
    first_line_norm = _normalize_line(first_line)
    last_line_norm = _normalize_line(last_line)
    content_lines = content.split('\n')
    first_snippet_line_norm = _normalize_line(content_lines[0])
    last_snippet_line_norm = _normalize_line(content_lines[-1])
    assert first_line_norm.endswith(first_snippet_line_norm), f"First line does not match: {first_line_norm} vs {first_snippet_line_norm}"
    assert last_line_norm.startswith(last_snippet_line_norm), f"Last line does not match: {last_line_norm} vs {last_snippet_line_norm}"
    # Build mapping from original indices to normalized length up to that index
    def _norm_len_prefix_positions(line: str) -> List[int]:
        positions: List[int] = [0]
        cur = 0
        for ch in line:
            if ch not in (" ", "\t"):
                cur += 1
            positions.append(cur)
        return positions

    # For start_column: the snippet's normalized first line is a suffix of the line's normalized form.
    # Compute how many normalized chars are before the snippet starts, then find the original index
    # where the normalized prefix length equals that number.
    total_norm_first = len(first_line_norm)
    target_norm_first = len(first_snippet_line_norm)
    prefix_norm_len = total_norm_first - target_norm_first
    positions_first = _norm_len_prefix_positions(first_line)
    try:
        k_start = next(i for i, v in enumerate(positions_first) if v == prefix_norm_len)
    except StopIteration:
        raise AssertionError(
            f"Failed to locate start column mapping for line: '{first_line}' (norm {first_line_norm}) "
            f"with snippet norm '{first_snippet_line_norm}'"
        )
    start_column = k_start + 1  # convert 0-based index to 1-based column

    # For end_column: the snippet's normalized last line is a prefix of the line's normalized form.
    # Find original index where normalized length equals the snippet normalized length -> that's the exclusive end.
    target_norm_last = len(last_snippet_line_norm)
    positions_last = _norm_len_prefix_positions(last_line)
    try:
        k_end = next(i for i, v in enumerate(positions_last) if v == target_norm_last)
    except StopIteration:
        raise AssertionError(
            f"Failed to locate end column mapping for line: '{last_line}' (norm {last_line_norm}) "
            f"with snippet norm '{last_snippet_line_norm}'"
        )
    end_column = k_end + 1  # exclusive end in 1-based column indexing
    return start_column, end_column

stats = {
    "no-match": [],
    "exact-match": [],
    "content-single-match": [],
    "multiple-match": [],
}


def _find_abs_paths(hinted_rel: str, repo_path: str) -> List[str]:
    ret = []
    # Try exact join
    abs_path_exact = os.path.join(repo_path, hinted_rel)
    if os.path.isfile(abs_path_exact):
        ret.append(abs_path_exact)
    else:
        # Try to find any file that ends with the hinted path
        for root, _, files in os.walk(repo_path):
            for name in files:
                abs_path = os.path.join(root, name)
                rel_path = os.path.relpath(abs_path, repo_path)
                rel_norm = rel_path.replace("\\", "/")
                hint_norm = hinted_rel.replace("\\", "/")
                if rel_norm.endswith(hint_norm):
                    ret.append(abs_path)
    return ret


def locate_ven(ven: VEN, repo: FrozenRepo, vuln_or_fixed: str) -> Optional[CodeZone]:
    """
    Locate the VEN's code_snippet within the repository, ignoring spaces and tabs during matching.
    Returns a CodeZone with precise start and end lines and columns if found, otherwise None.
    """
    repo_path = repo.get_path(vuln_or_fixed)

    candidates: List[Tuple[str, int, int]] = []

    # First try the hinted file_path (exact and endswith)
    abs_paths = _find_abs_paths(ven.file_path, repo_path)
    for abs_path in abs_paths:
        file_candidates = _search_in_file(ven.code_snippet, abs_path)
        candidates.extend(file_candidates)

    if not candidates:
        stats["no-match"].append(None)
        return None

    # Choose the best candidate based on scoring
    chosen = None
    for candidate in candidates:
        c_abs_path, s_line, e_line = candidate
        if s_line == ven.start_line_number and os.path.relpath(c_abs_path, repo_path) == ven.file_path:
            chosen = candidate
            stats["exact-match"].append(None)
            break
    if chosen is None:
        if len(candidates) == 1:
            stats["content-single-match"].append(None)
            chosen = candidates[0]
        else:
            stats["multiple-match"].append(len(candidates))
            return None
    
    best_abs, start_line, end_line = chosen
    best_rel = os.path.relpath(best_abs, repo_path)
    start_column, end_column = _find_columns(
        best_abs, start_line, end_line, ven.code_snippet
    )
    return CodeZone(
        repo=repo,
        vuln_or_fixed=vuln_or_fixed,
        file_path=best_rel,
        start_line=start_line,
        end_line=end_line,
        start_column=start_column,
        end_column=end_column,
    )


def _format_file_with_line_numbers(file_path: str) -> str:
    # Reading code here
    lines = read_lines_with_auto_encoding(file_path)
    formatted_lines = []
    for idx, line in enumerate(lines, start=1):
        formatted_lines.append(f"{idx:6}  {line.rstrip()}")
    return "\n".join(formatted_lines)


SYSTEM_PROMPT = """
You are a code analysis assistant. Your task is to locate a given code snippet within a codebase.

You will be provided with:
- target_snippet: a code snippet to locate (may be truncated/incomplete).
- hint_location: an assumed file path and start line number (may be inaccurate, the line number is 1-based).
- files: one or more codebase files, each with its file path and full text content.

Goal:
Find where target_snippet appears in the provided files and return the best match.

Matching rules:
- The target_snippet may be truncated; treat it as a contiguous substring that must appear in the file content.
- Prefer matches in the hinted file path; if multiple matches exist, choose the one whose start line number is closest to the hint. If still tied, choose the earliest occurrence in the file.

Output rules:
- Return a single JSON object with:
  {
    "file_path": string,
    "start_line_number": number,   // 1-based line number in the original file
    "code_snippet": string         // exact text copied from the original file, preserving formatting
  }
- The returned code_snippet must be exactly as it appears in the file (including whitespace, indentation, and newlines).

Return only the JSON object and nothing else.
""".strip()


def llm_locate_ven(
    ven: VEN, repo: FrozenRepo, vuln_or_fixed: str, recorder: LLMCostRecorder
) -> Optional[CodeZone]:
    repo_path = repo.get_path(vuln_or_fixed)
    file_paths = _find_abs_paths(ven.file_path, repo_path)
    if len(file_paths) == 0:
        return None

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {
            "role": "user",
            "content": f"The code snippet is assumed to be in file \"{ven.file_path}\", starting from line {ven.start_line_number}.\n"
            f"Here is the code snippet to locate:\n"
            f"```\n"
            f"{ven.code_snippet}\n"
            f"```",
        },
    ] + [
        {
            "role": "user",
            "content": f"Here is the content of the file \"{os.path.relpath(file_path, repo_path)}\":\n"
            f"```\n"
            f"{_format_file_with_line_numbers(file_path)}\n"
            f"```",
        }
        for file_path in file_paths
    ]
    logger.info(f'Locating VEN: code snippet length: {len(ven.code_snippet)}, total prompt size: {sum(len(m["content"]) for m in messages)}')
    resp_json = invoke_llm_json(
        model=SERVICE_MODELS['fix_code_snippet'],
        messages=messages,
        recorders=[recorder],
        name='fix_code_snippet',
        no_exception=True
    )
    os.makedirs(os.path.join(data_dir, 'debug', 'locate_ven'), exist_ok=True)
    with open(os.path.join(data_dir, 'debug', 'locate_ven', f'{datetime.now().strftime("%Y%m%d_%H%M%S")}.txt'), "w") as f:
        f.write("\n".join([m['content'] for m in messages]))
        f.write("\n\n=== LLM Response ===\n\n")
        f.write(json.dumps(resp_json, indent=2) if resp_json is not None else "None")
    if resp_json is None:
        return None
    abs_path = os.path.join(repo_path, resp_json["file_path"])
    if not os.path.isfile(abs_path):
        return None  # File not found
    candidates = _search_in_file(resp_json["code_snippet"], abs_path)
    if len(candidates) == 1:
        chosen_candidate = candidates[0]
    else:
        valid_candidates = []
        for candidate in candidates:
            c_abs_path, s_line, e_line = candidate
            if (
                s_line == resp_json["start_line_number"]
            ):
                valid_candidates.append(candidate)
        assert len(valid_candidates) <= 1
        if len(valid_candidates) == 1:
            chosen_candidate = valid_candidates[0]
        else:
            return None  # Not Found

    ret_abs_path, start_line, end_line = chosen_candidate
    start_col, end_col = _find_columns(
        ret_abs_path, start_line, end_line, resp_json["code_snippet"]
    )
    return CodeZone(
        repo=repo,
        vuln_or_fixed=vuln_or_fixed,
        file_path=os.path.relpath(ret_abs_path, repo_path),
        start_line=start_line,
        end_line=end_line,
        start_column=start_col,
        end_column=end_col,
        code_snippet=resp_json["code_snippet"],
    )

def auto_locate_ven(ven: VEN, repo: FrozenRepo, vuln_or_fixed: str, recorder: LLMCostRecorder, llm_max_tries: int = 1) -> CodeZone:
    loc_ret = locate_ven(ven, repo, vuln_or_fixed)
    n_tries = 0
    while loc_ret is None:
        if n_tries >= llm_max_tries:
            raise RuntimeError(f"Failed to locate VEN after {llm_max_tries} LLM attempts: at repo {repo.project_str} {vuln_or_fixed}, {json.dumps(ven.to_dict())}")
        loc_ret = llm_locate_ven(ven, repo, vuln_or_fixed, recorder=recorder)
        n_tries += 1
        
        
        
    return loc_ret


class Step2(Process):
    OPERATION_NAME = "step2"
    RESULT_NAME = "step2_results"
    FORMER_PROCESS = Step1

    def _run(self, task_id: str) -> None:
        os.makedirs(os.path.join(data_dir, "step2_results"), exist_ok=True)
        cve_id, it = task_id.split("_")
        vi = VulnerabilityInfo.load_data(cve_id)
        repo = vi.frozen_repo
        with open(
            os.path.join(data_dir, "step1_results", f"{task_id}.json"),
            "r",
            encoding="utf-8",
        ) as f:
            ven_list = json.load(f)
        ret = []
        for ven_data in ven_list:
            ven = VEN.from_dict(ven_data)
            loc_ret = auto_locate_ven(ven, repo, 'vuln', recorder=self.llm_recorder)
            ret.append(loc_ret)
        if all(r is not None for r in ret):
            with open(
                os.path.join(data_dir, "step2_results", f"{task_id}.json"), "w"
            ) as f:
                json.dump(
                    [r.to_dict() if r is not None else None for r in ret], f, indent=2
                )
        else:
            raise RuntimeError(f"Incomplete locating for {task_id}")
