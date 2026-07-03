from __future__ import annotations

from datetime import datetime
import time
import hashlib
import json
import os
import shutil
import threading
import traceback
from typing import Any
import inspect

from dotenv import load_dotenv
from loguru import logger
from openai import OpenAI
import openai
from openai.types.chat import ChatCompletion
from tqdm import tqdm

from common import SERVICE_MODELS
from get_ref import FailedItem, Item
from vepe.base import BinaryFileError, UnableDecodeFileError, data_dir, Dictable, read_lines_with_auto_encoding
from vepe.process import LLMCostRecorder, Process
from vepe.processor.base import VulnerabilityInfo, CVE, FrozenRepo
from vepe.static.joern import Joern
from vepe.utils.crawler import Crawler
from vepe.utils.error import handle_error
from vepe.utils.language import infer_language_from_file_paths
from vepe.utils.threads import run_tasks_with_threads

load_dotenv()
vuln_info_dir = os.path.join(data_dir, "vulnerability_info")


def limit_lines(code: str, max_lines: int = 50) -> str:
    lines = code.splitlines()
    if len(lines) <= max_lines:
        return code
    else:
        return "\n".join(lines[:max_lines]) + "\n... [truncated]"

def shift_back(line: int, col: int):
    if line == 1 and col == 1:
        raise ValueError('Cannot shift back from line 1, column 1')
    elif col == 1:
        return line - 1, -1
    else:
        return line, col - 1

def whole_line(start_line: int, end_line: int, start_col: int, end_col: int):
    return start_line, end_line, 1, -1

def extend(start_line: int, end_line: int, start_col: int, end_col: int, extend_lines: int = 2):
    new_start_line = max(1, start_line - extend_lines)
    new_end_line = end_line + extend_lines if end_line != -1 else -1
    return new_start_line, new_end_line, 1, -1

def extract_code(repo_path: str, file_path: str, start_line: int, end_line: int, start_col: int, end_col: int) -> str:
    abs_path = os.path.join(repo_path, file_path)
    if not os.path.isfile(abs_path):
        raise FileNotFoundError(f'File {file_path} not found in repository')
    # Reading code here
    all_lines = read_lines_with_auto_encoding(abs_path)
    if end_line == -1:
        end_line = len(all_lines)
    # Normalize line numbers (Joern is 1-based)
    start_idx = max(0, start_line - 1)
    end_idx = min(len(all_lines) - 1, end_line - 1)
    selected = all_lines[start_idx : end_idx + 1]
    if start_idx == end_idx:
        line = selected[0]
        selected = [line[start_col - 1 : end_col]] if end_col != -1 else [line[start_col - 1 :]]
    else:
        # first line slice from start_col to end
        selected[0] = selected[0][start_col - 1 :]
        # last line slice up to end_col
        selected[-1] = selected[-1][: end_col] if end_col != -1 else selected[-1]
    ret = ''.join(selected)
    if not ret.endswith('\n'):
        ret += '\n'
    return ret

def children_locations_to_area(children_locations: list[dict[str, int]]) -> tuple[int, int, int, int]:
    # t.ast.l.map(m => (m.lineNumber, m.columnNumber, m.code, m.label))
    locations = []
    for loc in children_locations:
        if not ('_1' in loc and '_2' in loc):
            locations.append((1, 1, loc.get('_3'), loc.get('_4')))  # fallback to metadata if line/col missing
            continue
        locations.append((loc['_1'], loc['_2'], loc.get('_3'), loc.get('_4')))  # (line, column, optional metadata)
    locations.sort()
    for loc in locations:
        print(f'({loc[0]}, {loc[1]}): {loc[2]} | {loc[3]}')
    start_loc, end_loc = locations[0], locations[-1]
    return start_loc[0], end_loc[0], start_loc[1], end_loc[1]


class FuncJoern(Joern):
    def __init__(self, id_: int, repo: FrozenRepo, vuln_or_fixed: str):
        super().__init__(id_, repo, vuln_or_fixed)
        self.ast_locations_cache: dict[str, dict[int, tuple[int, int]]] = {}

    def _get_area(self, file_path: str, node_id_set: set[int]):
        # t.ast.id
        if file_path not in self.ast_locations_cache:
            items = self.query_script('get_ast_locations', file_path=file_path)
            self.ast_locations_cache[file_path] = sorted([
                (it['_1'], (it['_2'], it['_3'])) 
                for it in items if '_2' in it and '_3' in it
            ], key=lambda x: x[1])
        all_locations = self.ast_locations_cache[file_path]
        
        inner_start, inner_end = all_locations[-1][1], all_locations[0][1]
        for node_id, loc in all_locations:
            if node_id in node_id_set:
                if loc < inner_start:
                    inner_start = loc
                if loc > inner_end:
                    inner_end = loc
        # print(f'Inner_start={inner_start}, inner_end={inner_end}')
        all_start, all_end = all_locations[0][1], all_locations[-1][1]
        outer_start, outer_end = all_start, all_end
        # print(f'All locations for file {file_path}:')
        # for node_id, loc in all_locations:
        #     marker = ' (in node_id_set)' if node_id in node_id_set else ''
        #     print(f'- node_id {node_id} at {loc}{marker}')
        # TODO: improvement, could use bisect to improve performance
        for node_id, loc in all_locations:
            if node_id in node_id_set:
                continue
            if loc < inner_start and loc > outer_start:
                outer_start = loc
            if loc > inner_end and loc < outer_end:
                outer_end = loc
        start_ret = inner_start
        end_ret = shift_back(*outer_end) if outer_end != all_end else all_end
        return whole_line(start_ret[0], end_ret[0], inner_start[1], end_ret[1])

    def fetch_code(self, repo_path: str, file_path: str, start_line: int | None = None, end_line: int | None = None) -> str:
        """
- Purpose: extract a precise code snippet from a file using 1-based line indices.
- Arguments:
    {
        "file_path": string,         // path relative to the repository root
        "start_line": integer|null,  // 1-based start line (>= 1, or null to indicate start of file)
        "end_line": integer|null,    // 1-based end line (>= start_line, or null to indicate end of file)
    }
        """
        if start_line is None:
            start_line = 1
        if end_line is None:
            end_line = -1
        # Read snippet directly from filesystem for accuracy and simplicity
        snippet = extract_code(repo_path, file_path, start_line, end_line, 1, -1)
        lf = '\n'
        return f'File {file_path} from line {start_line} to line {start_line + snippet.count(lf) - 1}:\n```\n{snippet}```\n'

    def search_in_code(self, repo_path: str, pattern: str, file_paths: list | None = None) -> str:
        """
- Purpose: perform a simple substring search (case-sensitive) across the repository files and return
  a readable list of matches (file path, line number, the matching line and a few surrounding lines).
- Arguments:
    {
        "pattern": string,               // substring to search for
        "file_paths": list[string]|null  // a list of file paths to restrict the search, or null/omitted to search all files
    }
        """
        # Implement a simple Python-based search across files in the repo for readability
        output = []
        results = []
        if file_paths is None:
            file_paths = []
            root = repo_path
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if d != '.git']
                for fn in filenames:
                    path = os.path.join(dirpath, fn)
                    file_paths.append(os.path.relpath(path, repo_path))
        for path in file_paths:
            abs_path = os.path.join(repo_path, path)
            if not os.path.isfile(abs_path):
                output.append(f'File {path} not found in repository. Skip searching this file.')
                continue
            # Reading code here
            try:
                lines = read_lines_with_auto_encoding(abs_path)
            except (UnableDecodeFileError, BinaryFileError):
                continue
            for i, line in enumerate(lines, start=1):
                if pattern in line:
                    results.append((path, i))
        if len(results) == 0:
            output.append('No matches found.')
        else:
            for path, line_num in results:
                ls, le, cs, ce = extend(line_num, line_num, 1, -1, extend_lines=2)
                lf = '\n'
                code_snippet = extract_code(repo_path, path, ls, le, cs, ce)
                output.append(f'Found pattern in file {path} at line {line_num}.\n'
                           f'File {path} from line {ls} to line {ls + code_snippet.count(lf) - 1}:\n'
                           f'```\n'
                           f'{code_snippet}'
                           f'```\n')
        return '\n'.join(output)

    def fetch_function_or_macro_definition(self, repo_path: str, name: str, file_path: str | None = None) -> str:
        """
- Purpose: retrieve one or more full function OR macro definitions matching a symbol name,
  optionally filtered by file path. Supports regular functions, function-like macros, and simple
  constant macros.
- Arguments:
    {
        "name": string         // exact symbol name to fetch (function name or macro name)
        "file_path": string|null,   // exact filename to restrict search, or null/omitted to search all files
    }
        """
        file_filter = f'&& m.filename == "{file_path}"' if file_path is not None else ""
        items = self.query_script('fetch_function', file_filter=file_filter, name=name)
        results = []
        for it in items:
            ln, cn, ln_end, cn_end, name, full_name, filename = [it[f'_{i}'] for i in range(1, len(it) + 1)]
            code_snippet = extract_code(repo_path, filename, ln, ln_end, cn, cn_end)
            entry = (f'Function {name} (full name: {full_name}) in file {filename} from line {ln} to line {ln_end - 1}:\n'
                     f'```\n'
                     f'{code_snippet}'
                     f'```\n')
            results.append(entry)
        if len(results) > 0:
            return '\n\n'.join(results)
        else:
            return 'No matching function or macro definitions found.'

    def fetch_class_or_struct_or_type_definition(self, repo_path: str, name: str, file_path: str | None = None) -> str:
        """
- Purpose: retrieve one or more class/struct/type (typedef) definitions matching a symbol name,
  optionally filtered by file path. Returns metadata and the exact source code snippet
  for each matching type declaration.
- Arguments:
    {
        "name": string              // exact type/class/struct/typedef name to fetch
        "file_path": string|null,   // exact filename to restrict search, or null/omitted to search all files
    }
        """
        file_filter = f'&& t.filename == "{file_path}"' if file_path is not None else ""
        items = self.query_script('fetch_class_definition', file_filter=file_filter, name=name)
        results = []
        for it in items:
            tname, full_name, filename, node_id_set = [it[f'_{i}'] for i in range(1, len(it) + 1)]
            ln, ln_end, cn, cn_end = self._get_area(filename, node_id_set)
            code_snippet = extract_code(repo_path, filename, ln, ln_end, cn, cn_end)
            entry = (f'Class/Type {tname} (full name: {full_name}) in file {filename} from line {ln} to line {ln_end - 1}:\n'
                     f'```\n'
                     f'{code_snippet}'
                     f'```\n')
            results.append(entry)
        if len(results) > 0:
            return '\n\n'.join(results)
        else:
            return 'No matching class, struct or type definitions found.'

    def fetch_variable_definitions(self, repo_path: str, name: str, file_path: str | None = None) -> str:
        """
- Purpose: find local or global variable declarations (excluding fields) that match the given name.
- Arguments:
    {
        "name": string              // variable name to search for
        "file_path": string|null,   // restrict to a single file if provided, or null/omitted to search all files
    }
        """
        file_filter = f'&& c.location.filename == "{file_path}"' if file_path is not None else ""
        items = self.query_script('fetch_variable_definitions', file_filter=file_filter, name=name)
        results = []
        for it in items:
            found_name, filename, node_id = [it[f'_{i}'] for i in range(1, len(it) + 1)]
            ln, ln_end, cn, cn_end = self._get_area(filename, {node_id})
            code_snippet = extract_code(repo_path, filename, ln, ln_end, cn, cn_end)
            entry = (f'Variable "{found_name}" in file {filename} from line {ln} to line {ln_end - 1}:\n'
                     f'```\n'
                     f'{code_snippet}'
                     f'```\n')
            results.append(entry)
        if len(results) > 0:
            return '\n\n'.join(results)
        else:
            return 'No matching variable definitions found.'

    def find_variable_usage(self, repo_path: str, name: str, file_path: str | None = None) -> str:
        """
- Purpose: find usages (read/write/call sites) of a variable by name (excluding fields).
- Arguments:
    {
        "name": string              // variable name to search for
        "file_path": string|null,   // restrict to a single file if provided, or null/omitted to search all files
    }
        """
        file_filter = f'&& u.location.filename == "{file_path}"' if file_path is not None else ""
        items = self.query_script('find_variable_usage', file_filter=file_filter, name=name)
        results = []
        for it in items:
            variable_name, filename, node_id_set = [it[f'_{i}'] for i in range(1, len(it) + 1)]
            ln, ln_end, cn, cn_end = self._get_area(filename, set(node_id_set))
            lf = '\n'
            code_snippet = extract_code(repo_path, filename, ln, ln_end, cn, cn_end)
            results.append(
                f'Usage of variable "{variable_name}" in file {filename}\n'
                f'File {filename} from line {ln} to line {ln + code_snippet.count(lf) - 1}:\n'
                f'```\n'
                f'{code_snippet}'
                f'```\n'
            )

        if not results:
            return 'No variable usages found.'
        else:
            return '\n'.join(results)

    def find_field_access(self, repo_path: str, name: str, file_path: str | None = None) -> str:
        """
- Purpose: find member/field access usages like `.x` or `->x` by field name.
- Arguments:
    {
        "name": string              // field/member name to search for
        "file_path": string|null,   // restrict to a single file if provided, or null/omitted to search all files
    }
        """
        file_filter = f'&& f.location.filename == "{file_path}"' if file_path is not None else ""
        items = self.query_script('find_field_access', file_filter=file_filter, name=name)
        results = []
        for it in items:
            code, filename, line, node_id_set = [it[f'_{i}'] for i in range(1, len(it) + 1)]
            ln, ln_end, cn, cn_end = self._get_area(filename, set(node_id_set))
            lf = '\n'
            code_snippet = extract_code(repo_path, filename, ln, ln_end, cn, cn_end)
            results.append(
                f'Field access "{name}" (code: {code}) in file {filename} at line {line}.\n'
                f'File {filename} from line {ln} to line {ln + code_snippet.count(lf) - 1}:\n'
                f'```\n{code_snippet}```\n'
            )
        if len(results) == 0:
            return 'No field accesses found.'
        return '\n'.join(results)

    def find_call_sites(self, repo_path: str, name: str, file_path: str | None = None) -> str:
        """
- Purpose: find call sites that invoke a function or macro by name across the codebase.
- Arguments:
    {
        "name": string,   // exact callee function or macro name to find callers for
        "file_path": string|null  // optional exact filename to restrict search, or null/omitted to search all files
    }
        """
        # Use the scala helper script via query_script for consistency with other tools
        file_filter = f'&& c.location.filename == "{file_path}"' if file_path is not None else ""
        items = self.query_script('find_call_sites', file_filter=file_filter, name=name)
        results = []
        if not isinstance(items, list):
            return 'No call sites found.'

        for it in items:
            call_name = it.get('_1')
            method_full = it.get('_2')
            line = it.get('_3')
            filename = it.get('_4')
            line_str = f"line {line}"
            ls, le, cs, ce = extend(line, line, 1, -1, extend_lines=2)
            lf = '\n'
            code_snippet = extract_code(repo_path, filename, ls, le, cs, ce)
            results.append(f'Call to method "{call_name}" (full name: {method_full}) at {filename}:{line_str}\n'
                        f'File {filename} from line {ls} to line {ls + code_snippet.count(lf) - 1}:\n'
                        f'```\n'
                        f'{code_snippet}'
                        f'```\n')

        if not results:
            return 'No call sites found.'
        return '\n'.join(results)
    
    DOCS: dict[str, str] = {
        func.__name__: (func.__doc__ or '') for func in [
            fetch_code,
            search_in_code,
            fetch_function_or_macro_definition,
            fetch_class_or_struct_or_type_definition,
            fetch_variable_definitions,
            find_variable_usage,
            find_field_access,
            find_call_sites,
            # get_CFG,         # ignore for now
            # slice_forward,   # ignore for now
            # slice_backward,  # ignore for now
            # taint_analysis,  # ignore for now
            # get_DPG,         # ignore for now
            # query_joern,     # forbidden
        ]
    }


class VEN(Dictable):
    """
    A Vulnerability Evidence Node (VEN) representing a precise code location and its contribution to the vulnerability.
    """

    API_SOURCES = {
        "program_language_internal",
        "standard_library",
        "inside_repo",
        "outside_repo",
    }
    API_NAME_EXPRESSIVENESS_VALUES = {
        "clear_enough_for_key_operation",
        "ambiguous_for_key_operation",
    }

    def __init__(
        self,
        file_path: str,
        start_line_number: int,
        code_snippet: str,
        contribution: str,
        ven_type: str | None = None,
        key_operation: str | None = None,
        api_name: str | None = None,
        api_source: str | None = None,
        api_name_expressiveness: str | None = None,
    ):
        self.file_path = file_path
        self.start_line_number = start_line_number
        self.code_snippet = code_snippet
        self.contribution = contribution
        self.ven_type = ven_type
        self.key_operation = key_operation
        self.api_name = api_name
        self.api_source = api_source
        self.api_name_expressiveness = api_name_expressiveness

    @classmethod
    def from_dict(cls, data: dict) -> VEN:
        return cls(
            file_path=data["file_path"],
            start_line_number=data["start_line_number"],
            code_snippet=data["code_snippet"],
            contribution=data["contribution"],
            ven_type=data.get("ven_type"),
            key_operation=data.get("key_operation"),
            api_name=data.get("api_name"),
            api_source=data.get("api_source"),
            api_name_expressiveness=data.get("api_name_expressiveness"),
        )

    def to_dict(self) -> dict:
        data = {
            "file_path": self.file_path,
            "start_line_number": self.start_line_number,
            "code_snippet": self.code_snippet,
            "contribution": self.contribution,
        }
        if self.ven_type is not None:
            data["ven_type"] = self.ven_type
        if self.key_operation is not None:
            data["key_operation"] = self.key_operation
        if self.api_name is not None:
            data["api_name"] = self.api_name
        if self.api_source is not None:
            data["api_source"] = self.api_source
        if self.api_name_expressiveness is not None:
            data["api_name_expressiveness"] = self.api_name_expressiveness
        return data


class InsufficientChainExtraction(Exception):
    def __init__(self, key_operation: str, file_path: str, start_line_number: int):
        super().__init__(
            f'InsufficientChainExtraction: KEY VEN for "{key_operation}" uses an inside_repo API with '
            f'ambiguous_for_key_operation at {file_path}:{start_line_number}'
        )


class AmbiguousExternalFactor(Exception):
    def __init__(self, key_operation: str):
        super().__init__(
            f'AmbiguousExternalFactor: all KEY VENs for "{key_operation}" are outside_repo and '
            'ambiguous_for_key_operation'
        )


class EmptyChain(Exception):
    def __init__(self):
        super().__init__('EmptyChain: the extracted VEN chain is empty')

def validate_ven_chain(ven_list: list[VEN]) -> None:
    key_operation_to_vens: dict[str, list[VEN]] = {}

    if len(ven_list) == 0:
        raise EmptyChain()

    for ven in ven_list:
        if ven.ven_type != "KEY":
            continue
        assert ven.key_operation is not None

        if (
            ven.api_source == "inside_repo"
            and ven.api_name_expressiveness == "ambiguous_for_key_operation"
        ):
            raise InsufficientChainExtraction(
                key_operation=ven.key_operation,
                file_path=ven.file_path,
                start_line_number=ven.start_line_number,
            )

        key_operation_to_vens.setdefault(ven.key_operation, []).append(ven)

    for key_operation, key_vens in key_operation_to_vens.items():
        if all(
            ven.api_source == "outside_repo"
            and ven.api_name_expressiveness == "ambiguous_for_key_operation"
            for ven in key_vens
        ):
            raise AmbiguousExternalFactor(key_operation=key_operation)


def infer_ven_chain_language(ven_list: list[VEN]) -> str:
    """Infer the dominant programming language of a VEN chain from file extensions."""
    return infer_language_from_file_paths(ven.file_path for ven in ven_list)


# =========================
# LLM Orchestration (tool_calls protocol)
# =========================

SYSTEM_PROMPT_TOOLCALLS = ("""
# Goal
You are a security analysis assistant specialized in vulnerability root cause analysis.
Your task is to analyze a given vulnerability using the provided CVE description, CWE description, reference information, and patch diff, then extract a complete Vulnerability Evidence Chain from the vulnerable source code.
The CVE description, CWE description, and patch diff are reliable inputs for this task. Reference information extracted from webpages is auxiliary only: it may be incomplete or partially inaccurate, and must be validated against the actual code.


# Core Task
The output is a Vulnerability Evidence Chain composed of VENs (Vulnerability Evidence Nodes).
Each VEN must contain:
- a precise code snippet copied exactly from the vulnerable source code, and
- a textual explanation describing what that code does and how it contributes to the vulnerability.

The chain must explain the vulnerability causally, from root cause through the important intermediate steps.


# Key Concepts
1. Key Operations
- Key Operations are defined at the vulnerability-type level, not invented specifically for the current defect instance.
- First identify the generic Key Operations for the vulnerability type, then map those Key Operations onto the concrete code of the current defect in later steps.
- Do not make Key Operations overly specific to the current project, function, variable name, or patch details.
- Examples:
    - Use After Free: allocation, free, use.
    - Memory leak: allocation, ignored-release.
    - OS command injection: external-input and execute-command.
- Every Key Operation you identify must be covered in the final VEN chain.

2. VEN Types
- There are exactly two VEN types:
    - KEY: a VEN that corresponds to one Key Operation (A Key Operation may have multiple KEY VENs).
    - ASSOCIATED: a VEN that does not itself correspond to a Key Operation, but provides relevant supporting evidence between or around Key Operations.
- Associated VENs may include any vulnerability-related code, such as structure definitions, array definitions, variable assignments, control-flow branches, helper calls, or other supporting context.

3. API Source
- Every KEY VEN must include `api_source`, which describes where the implementation of the relevant function/API/operation resides.
- Allowed values for `api_source`:
    - `program_language_internal`: a programming-language built-in operation such as assignment, arithmetic, array access, dereference, memory access, or similar direct operations.
    - `standard_library`: a standard-library API. This means only the standard library, not a well-known third-party library.
    - `inside_repo`: the implementation is inside the repository. All inside-repo functions are, in principle, retrievable with the provided tools.
    - `outside_repo`: the implementation is outside the repository. Outside-repo implementations are not retrievable with the provided tools.

4. API Name
- Every KEY VEN must include `api_name`, which is the exact API/syntax name used by that VEN snippet for the current Key Operation.
- `api_name` can be:
    - a function/API/macro name (for example: `malloc`, `strcpy`, `my_custom_free`), or
    - a programming-language internal operator/syntax token (for example: `=`, `==`, `+`, `[]`, `*`, `->`, `.`, `while`, `if`, `return`).
- For programming-language internal operations that cannot be represented by a concrete symbol or token in the code (such as receiving a function parameter, making a function call, or returning a value), you may use a descriptive string in parentheses, such as `(parameter)`, `(call)`, etc., as the `api_name`.
- Use the most direct, minimal name/symbol or descriptive string that corresponds to the operation shown in the snippet.

5. API Name Expressiveness
- Every KEY VEN must include `api_name_expressiveness`.
- A function/API/operator has both a name (or directly visible syntax for language-internal operations) and an implementation. The implementation determines the full behavior, but we only care whether the name/syntax is expressive enough for the current Key Operation.
- The question is not whether the name fully captures every aspect of the implementation. The question is whether the name/syntax is accurate enough for a reader to infer the behavior relevant to the current Key Operation.
- Example judgments:
    - An API named `xxxfree` strongly suggests memory deallocation, so for the Key Operation "free" its `api_name_expressiveness` should be `clear_enough_for_key_operation`.
    - The same name `xxxfree` does not by itself establish null-pointer handling behavior, so for a null-pointer-related Key Operation its `api_name_expressiveness` should be `ambiguous_for_key_operation`.
    - An API named `xxxclean` does not clearly indicate whether it frees memory or only resets fields, so for the Key Operation "free" its `api_name_expressiveness` should be `ambiguous_for_key_operation`.
- Allowed values for `api_name_expressiveness`:
    - `clear_enough_for_key_operation`
    - `ambiguous_for_key_operation`

6. Relationship Between Key VENs and API Metadata
- A Key Operation may correspond to multiple KEY VENs.
- All KEY VENs for the same Key Operation must use the same `key_operation` value.
- Every KEY VEN must include `api_name`, `api_source`, and `api_name_expressiveness`.
- Different KEY VENs for the same Key Operation may legitimately have different `api_source` and `api_name_expressiveness` values if they rely on different operations or APIs.
- Assign these metadata fields based on the operation/function actually shown in the VEN code snippet, not based on assumptions about code that is not in the snippet.

7. Vulnerability Context
- The vulnerability context used by the downstream pipeline consists of:
  (a) every function that contains at least one line included in any VEN code snippet; and
  (b) every VEN code snippet that is outside any function (e.g., global definitions, type/struct declarations, macros, constants).
- Any function that contains a VEN code snippet will be automatically expanded to the whole function by downstream static analysis. You do NOT need to output the whole function explicitly just to provide function-level context.
- If understanding a VEN requires directly related local definitions (e.g., a nearby struct/field or macro used by that VEN), include those definitions as ASSOCIATED VENs, so that they will be a part of the vulnerability context.


# Evidence Requirements
1. Exact-code evidence
- Every VEN code snippet must be copied verbatim from the vulnerable source code.
- Do not alter, annotate, trim, summarize, reformat, normalize, or add comments to the code snippet.
- Preserve original whitespace, indentation, and line breaks.
- Never use the patch diff itself as VEN code evidence. The patch diff is only for understanding the vulnerability.
- Reference information from webpages may be helpful for analysis, but code from those references must not be copied directly into VENs unless you fetch the exact source code using the tools.

2. Snippet selection and granularity
- Choose the smallest contiguous code snippet that directly supports the claim made by that VEN.
- Prefer small, focused VENs over long snippets.
- If one region of code contributes multiple distinct roles, split it into multiple VENs.
- If one code region must serve multiple roles and cannot be cleanly separated, overlapping VEN snippets are allowed.

3. Completeness of the chain
- The final VEN chain must be complete enough to explain the vulnerability clearly.
- Every identified Key Operation must appear in at least one KEY VEN.
- Use the reliable CVE description, CWE description, and patch diff to guide what evidence to collect and how to explain it, but absorb the essential insight from those materials into the VEN chain itself.
- The chain should be sufficient for a security researcher to understand the root cause later without having to reopen the original CVE/CWE description, patch diff, or webpage references.

4. Completeness only based on code
- The vulnerability context should be as self-sufficient as reasonably possible: aim for the vulnerability to be inferable from that code alone.
- Ideally, a reader should be able to identify the vulnerability using only:
  (a) the code included in the vulnerability context, but without VEN explanations, CVE text, patch text, or any code outside the context.
  (b) common knowledge about programming languages and standard libraries, but without any knowledge of third-party libraries.
  (c) proper behaviour inference based on the name of the APIs.
- Prefer evidence that avoids the combination `api_source = outside_repo` and `api_name_expressiveness = ambiguous_for_key_operation` whenever possible.
- If a KEY VEN uses an API/operation with `api_source = inside_repo` and `api_name_expressiveness = ambiguous_for_key_operation`, try to fetch the relevant in-repo implementation and refine the VEN chain so that the behavior relevant to that Key Operation is grounded in code.
- For each Key Operation, if the currently collected KEY VENs are all weak evidence such as `api_source = outside_repo` together with `api_name_expressiveness = ambiguous_for_key_operation`, continue searching for better in-repo or clearer evidence when possible.
- However, do not loop forever. If after reasonable effort you still cannot find stronger evidence, you may terminate with the best chain you can support, as long as you make the evidence as complete and grounded as possible.
- Reachability is evaluated under an over-approximation assumption: treat all inputs to the vulnerability context as unconstrained (any possible values). Do not require proof that such inputs are realistic in a specific runtime environment.
- If the minimal context defined above is insufficient for code-only vulnerability understanding, extend the context with additional VENs until completeness is satisfied.

5. Special handling for missing operations
- Some vulnerabilities involve the absence of an expected operation, such as a memory leak where one branch releases memory and another branch does not.
- In such cases, the evidence may be flexible. Use whatever combination of VENs best shows the relevant behavior, as long as the chain clearly demonstrates the missing operation and its importance.
- For example, for a memory leak vulnerability, one KEY VEN may show where memory is allocated, another KEY VEN may show a branch that returns without releasing it, and another KEY or ASSOCIATED VEN may show the sibling branch where release does happen.

# Reference Information
You will also be provided with reference information extracted from the web.
Unlike the CVE description, CWE description, and patch diff, this reference information is not treated as authoritative.
It may help your reasoning, but it may also be incomplete or partially inaccurate.
Use it only as auxiliary reference, validate it with the actual code, and ground VENs in the vulnerable source code.


# Tool Usage Protocol
You can request code by emitting tool_calls in a JSON object. The tool only provide you code inside the repository.
You MUST follow the protocol below.

IMPORTANT: This environment does NOT support native tool calling/function calling from the model API.
- Do NOT output or rely on any provider-native tool call format (for example: function_call, tool_calls in API metadata, xml tool tags, or any non-JSON side channel).
- If you need tools, set "tool_calls" to a non-empty array of tool call objects and wait for the next user message containing {"tool_results": [...]}.

## Output protocol (STRICT)
For EVERY assistant turn, output ONLY one JSON object with EXACTLY these top-level keys:
- "analysis_text": string
- "tool_calls": array of tool call objects
- "ven_list": array of VEN objects (may be a partial draft until the final step)

`analysis_text` can be anything you want to write to explain your reasoning, but it will NOT be treated as part of the final answer. Only the `ven_list` in the final step (when `tool_calls` is empty) will be treated as the final answer.

Tool call object schema:
{
        "tool_name": one of """ + json.dumps(list(FuncJoern.DOCS.keys())) + """,
        "arguments": object (JSON)
}

VEN object schema:
- Common fields required for ALL VENs:
{
        "ven_type": "KEY" | "ASSOCIATED",
        "file_path": string,
        "start_line_number": integer (no need to be precise),
        "code_snippet": string (exact copy from source code),
        "contribution": string
}

- Additional fields required ONLY when `ven_type` is `KEY`:
{
    "key_operation": string,
    "api_name": string,
    "api_source": "program_language_internal" | "standard_library" | "inside_repo" | "outside_repo",
    "api_name_expressiveness": "clear_enough_for_key_operation" | "ambiguous_for_key_operation"
}

Rules for VEN objects:
- Every KEY VEN must correspond to exactly one Key Operation through `key_operation`.
- Multiple KEY VENs may share the same `key_operation` value.
- Every KEY VEN must include non-empty `api_name` and valid values for both `api_source` and `api_name_expressiveness`.
- Do not output any fields other than the ones defined above.

Do NOT output anything other than the single JSON object.

## Detailed Schema for Each Tool
""" + '\n'.join([f"{i}) {name}{doc}" for i, (name, doc) in enumerate(FuncJoern.DOCS.items(), start=1)]) + """

## Tool results delivery and parsing
- After you emit tool_calls, the system will execute them and return a message with {"tool_results": [...] } where each element includes:
        {
                "tool_name": "...",
                "arguments": {...},
                "ok": true|false,
                "output": <string>,
                "error": <string>
        }
- Treat code in tool output as exact source code. When you include it in a VEN, copy it verbatim.


# Termination Rule
- If you output "tool_calls": [], that means you terminate the analysis.
- ONLY at the termination step, when `tool_calls` is empty, your `ven_list` will be treated as the FINAL answer.
- You may output a draft `ven_list` before termination, but it will NOT be treated as final.

""").strip()


class ToolDispatcher:
    def __init__(self, joern: FuncJoern):
        self.joern = joern

    def call(self, name: str, arguments: dict) -> str:
        repo_path = self.joern.repo.vuln_path

        # Validate tool name presence
        if name not in FuncJoern.DOCS.keys():
            raise ValueError(f"Unknown tool_name: {name}")
        assert hasattr(self.joern, name), f'Tool "{name}" is not implemented in FuncJoern'
        method = getattr(self.joern, name)

        # Build kwargs by reflecting on the method signature
        sig = inspect.signature(method)
        call_kwargs: dict[str, Any] = {}
        for param_name, param in sig.parameters.items():
            # Inject repo_path when requested
            if param_name == 'repo_path':
                call_kwargs['repo_path'] = repo_path
            elif param_name in arguments:
                val = arguments[param_name]
                expected_type: str = param.annotation
                if expected_type != inspect.Parameter.empty and not isinstance(val, eval(expected_type)):
                    raise ValueError(f'Argument "{param_name}" for tool "{name}" expects type {expected_type}, but got {type(val)}')
                call_kwargs[param_name] = val
            elif param.default != inspect.Parameter.empty:
                pass
            else:
                raise ValueError(f'Missing required argument "{param_name}" for tool "{name}"')
        logger.info(f'[Tool] Call {name} with arguments: {", ".join([f"{k}={v}" for k, v in call_kwargs.items() if k != "repo_path"])}')
        return method(**call_kwargs)


def init_openai_client(model: str) -> tuple[OpenAI, str]:
    real_model, actual_provider = model.split('@')
    base_url, api_key = os.environ[f"{actual_provider.upper()}_BASE_URL"], os.environ[f"{actual_provider.upper()}_API_KEY"]
    real_model = real_model.replace('_-_', '/')
    return OpenAI(base_url=base_url, api_key=api_key), real_model


def build_chat_completion_kwargs(model: str, messages: list[dict[str, str]], temperature: float = 0) -> dict[str, Any]:
    """
    Build request kwargs for chat.completions.create.

    DeepSeek special handling:
    - "*-thinking" suffix in model name enables thinking mode.
    - Thinking mode always uses max effort.
    - Without the suffix, thinking mode is explicitly disabled.
    """
    extra: dict[str, Any] = {}

    if model.lower().startswith('deepseek-'):
        model = model.lower()
        assert model not in ['deepseek-chat', 'deepseek-reasoner'], (
            'The model name "deepseek-chat" or "deepseek-reasoner" are ambiguous. '
            'Please specify the full model name.'
        )
        thinking_suffix = '-thinking'
        if model.endswith(thinking_suffix):
            model = model[:-len(thinking_suffix)]
            extra = {
                'extra_body': {"thinking": {"type": "enabled"}},
            }
        else:
            extra = {
                'extra_body': {"thinking": {"type": "disabled"}},
            }
        assert model in ('deepseek-v4-flash', 'deepseek-v4-pro')
        

    return {
        'model': model,
        'temperature': temperature,
        'messages': messages,
        **extra,
    }


def _extract_native_tool_calls(message: Any) -> list[dict[str, Any]]:
    """
    Extract provider-native tool/function calls from a chat message and convert
    them into this project's JSON tool_calls schema.
    """
    converted: list[dict[str, Any]] = []

    def _to_args_obj(raw_args: Any) -> dict[str, Any]:
        if isinstance(raw_args, dict):
            return raw_args
        if isinstance(raw_args, str):
            try:
                obj = json.loads(raw_args)
                return obj if isinstance(obj, dict) else {"_raw": raw_args}
            except Exception:
                return {"_raw": raw_args}
        return {}

    tool_calls = getattr(message, 'tool_calls', None) or []
    for tc in tool_calls:
        fn = getattr(tc, 'function', None)
        if fn is None:
            continue
        name = getattr(fn, 'name', None)
        if not isinstance(name, str) or not name:
            continue
        arguments = _to_args_obj(getattr(fn, 'arguments', None))
        converted.append({
            'tool_name': name,
            'arguments': arguments,
        })

    # Backward-compatible field some providers may use.
    function_call = getattr(message, 'function_call', None)
    if function_call is not None:
        name = getattr(function_call, 'name', None)
        if isinstance(name, str) and name:
            arguments = _to_args_obj(getattr(function_call, 'arguments', None))
            converted.append({
                'tool_name': name,
                'arguments': arguments,
            })

    return converted


def _strip_think_block(text: str) -> str:
    think_start, think_end = text.find('<think>'), text.rfind('</think>')
    if think_start != -1 and think_end != -1 and think_end > think_start:
        return text[think_end + len('</think>'):]
    return text

class APIStatusRecorder:
    PENDING_TIMEOUT_SECONDS = 20 * 60

    class BrokenAPI(Exception):
        def __init__(self, message: str):
            super().__init__(f'Broken LLM API: {message}')
    
    def __init__(self, record_folder: str = os.path.join(data_dir, 'api_status')):
        self.record_folder = record_folder
        self.events_path = os.path.join(self.record_folder, 'events.jsonl')
        self.invocations_dir = os.path.join(self.record_folder, 'invocations')
        self._lock = threading.Lock()
        self._seq = 0

        os.makedirs(self.record_folder, exist_ok=True)
        os.makedirs(self.invocations_dir, exist_ok=True)
        if not os.path.exists(self.events_path):
            with open(self.events_path, 'a', encoding='utf-8'):
                pass

    @staticmethod
    def _now_iso() -> str:
        return datetime.now().isoformat(timespec='microseconds')

    @staticmethod
    def _to_float_timestamp(iso_ts: str) -> float:
        return datetime.fromisoformat(iso_ts).timestamp()

    def _invocation_path(self, invoke_id: str) -> str:
        return os.path.join(self.invocations_dir, f'{invoke_id}.json')

    @staticmethod
    def _provider_group_of(model: str) -> str:
        return model.split('@')[1]

    def _append_event(self, event: dict[str, Any]) -> None:
        with open(self.events_path, 'a', encoding='utf-8') as f:
            f.write(json.dumps(event, ensure_ascii=False) + '\n')

    def _atomic_dump_json(self, path: str, data: dict[str, Any]) -> None:
        tmp = f'{path}.tmp.{os.getpid()}.{threading.get_ident()}'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)

    def _safe_message_preview(self, resp: ChatCompletion, max_len: int = 300) -> str:
        msg = resp.choices[0].message
        content = msg.content if msg is not None else None
        if isinstance(content, str):
            preview = content
        else:
            preview = json.dumps(content, ensure_ascii=False)
        return preview[:max_len]

    def _status_with_timeout(self, invocation: dict[str, Any], now_ts: float) -> str:
        status = invocation.get('status')
        if status in {'ok', 'broken', 'orphan_receive'}:
            return status
        send_time = invocation.get('send_time')
        if not isinstance(send_time, str):
            return 'broken'
        try:
            send_ts = self._to_float_timestamp(send_time)
        except Exception:
            send_ts = 0.0
        if send_ts <= 0:
            return 'broken'
        if now_ts - send_ts > self.PENDING_TIMEOUT_SECONDS:
            return 'broken'
        return 'pending'
    
    def send(self, model: str) -> str:  # invoke ID
        # Record the request is sent, including the model name and timestamp.
        now_iso = self._now_iso()
        thread_name = threading.current_thread().name
        provider_group = self._provider_group_of(model)
        with self._lock:
            self._seq += 1
            invoke_id = f'{int(time.time() * 1000)}_{threading.get_ident()}_{self._seq}'
            invocation = {
                'invoke_id': invoke_id,
                'model': model,
                'provider_group': provider_group,
                'thread_name': thread_name,
                'status': 'sent',
                'send_time': now_iso,
                'receive_time': None,
                'latency_ms': None,
                'ok': None,
                'error': None,
                'response_preview': None,
            }
            self._atomic_dump_json(self._invocation_path(invoke_id), invocation)
            self._append_event({
                'event': 'send',
                'invoke_id': invoke_id,
                'model': model,
                'provider_group': provider_group,
                'thread_name': thread_name,
                'time': now_iso,
            })
        return invoke_id
    
    def receive(self, invoke_id: str, resp: Any) -> None:
        error_msg = None
        now_iso = self._now_iso()
        if not isinstance(resp, ChatCompletion):
            error_msg = f'Expected ChatCompletion, got {type(resp)}: {resp}'
        elif not resp.choices:
            error_msg = 'ChatCompletion response without choices'
        elif resp.choices[0].message is None:
            error_msg = 'ChatCompletion response without message'
        elif resp.choices[0].message.content is None:
            error_msg = 'ChatCompletion response with empty message'

        with self._lock:
            path = self._invocation_path(invoke_id)
            if os.path.exists(path):
                with open(path, 'r', encoding='utf-8') as f:
                    invocation = json.load(f)
            else:
                raise RuntimeError(f'Invocation record not found for invoke_id: {invoke_id}')

            send_ts = self._to_float_timestamp(invocation.get('send_time') or '')
            recv_ts = self._to_float_timestamp(now_iso)
            latency_ms = int(max(0.0, recv_ts - send_ts) * 1000) if send_ts > 0 else None

            invocation['receive_time'] = now_iso
            invocation['latency_ms'] = latency_ms
            invocation['ok'] = error_msg is None
            invocation['status'] = 'ok' if error_msg is None else 'broken'
            invocation['error'] = error_msg
            if error_msg is None:
                invocation['response_preview'] = self._safe_message_preview(resp)

            self._atomic_dump_json(path, invocation)
            self._append_event({
                'event': 'receive',
                'invoke_id': invoke_id,
                'time': now_iso,
                'model': invocation.get('model'),
                'provider_group': invocation.get('provider_group', self._provider_group_of(invocation.get('model') or '')),
                'ok': error_msg is None,
                'latency_ms': latency_ms,
                'error': error_msg,
            })
        
        if error_msg is not None:
            raise APIStatusRecorder.BrokenAPI(error_msg)

    def status_report(self, recent_minutes: int | None = None) -> str:
        # Generate a report of API status based on recorded data.
        with self._lock:
            files = [
                os.path.join(self.invocations_dir, name)
                for name in os.listdir(self.invocations_dir)
                if name.endswith('.json')
            ]

            total = 0
            ok = 0
            broken = 0
            pending = 0
            per_group_model: dict[tuple[str, str], dict[str, int | float]] = {}
            latencies_all_non_timeout: list[int] = []
            latencies_ok: list[int] = []
            now_ts = time.time()
            cutoff_ts = None if recent_minutes is None else now_ts - recent_minutes * 60
            timeout_latency_ms = self.PENDING_TIMEOUT_SECONDS * 1000

            for path in tqdm(files, desc='Load API logs'):
                if now_ts - os.stat(path).st_mtime > self.PENDING_TIMEOUT_SECONDS:
                    continue
                try:
                    with open(path, 'r', encoding='utf-8') as f:
                        it = json.load(f)
                except Exception:
                    continue

                if cutoff_ts is not None:
                    send_time = it.get('send_time')
                    if not isinstance(send_time, str):
                        continue
                    try:
                        send_ts = self._to_float_timestamp(send_time)
                    except Exception:
                        continue
                    if send_ts < cutoff_ts:
                        continue

                total += 1
                model = it.get('model') or 'unknown'
                provider_group = (it.get('provider_group') or self._provider_group_of(model))
                status = self._status_with_timeout(it, now_ts)
                key = (provider_group, model)
                stat = per_group_model.setdefault(
                    key,
                    {
                        'total': 0,
                        'ok': 0,
                        'broken': 0,
                        'pending': 0,
                        'latency_all_non_timeout_sum': 0,
                        'latency_all_non_timeout_count': 0,
                        'latency_ok_sum': 0,
                        'latency_ok_count': 0,
                    },
                )
                stat['total'] += 1

                if status == 'ok':
                    ok += 1
                    stat['ok'] += 1
                elif status in {'broken', 'orphan_receive'}:
                    broken += 1
                    stat['broken'] += 1
                else:
                    pending += 1
                    stat['pending'] += 1

                latency = it.get('latency_ms')
                if isinstance(latency, int) and latency <= timeout_latency_ms:
                    latencies_all_non_timeout.append(latency)
                    stat['latency_all_non_timeout_sum'] += latency
                    stat['latency_all_non_timeout_count'] += 1
                    if status == 'ok':
                        latencies_ok.append(latency)
                        stat['latency_ok_sum'] += latency
                        stat['latency_ok_count'] += 1

            avg_latency_all_non_timeout = int(sum(latencies_all_non_timeout) / len(latencies_all_non_timeout)) if latencies_all_non_timeout else None
            avg_latency_ok = int(sum(latencies_ok) / len(latencies_ok)) if latencies_ok else None

            lines = [
                'API Status Report',
                f'- folder: {self.record_folder}',
                f'- recent_minutes: {recent_minutes if recent_minutes is not None else "all"}',
                f'- total: {total}',
                f'- ok: {ok}',
                f'- broken: {broken}',
                f'- pending: {pending}',
                f'- timeout_rule: pending <= {self.PENDING_TIMEOUT_SECONDS // 60}m, failed > {self.PENDING_TIMEOUT_SECONDS // 60}m',
                f'- avg_latency_ms_all_non_timeout: {avg_latency_all_non_timeout if avg_latency_all_non_timeout is not None else "n/a"}',
                f'- avg_latency_ms_ok_only: {avg_latency_ok if avg_latency_ok is not None else "n/a"}',
                '- by_provider_group_and_model:',
            ]
            rows: list[tuple[str, str, int, int, int, int, str, str, str]] = []
            for provider_group, model in sorted(per_group_model.keys()):
                st = per_group_model[(provider_group, model)]
                finished = st['ok'] + st['broken']
                success_rate = (st['ok'] / finished) if finished > 0 else None
                group_avg_latency_all_non_timeout = int(st['latency_all_non_timeout_sum'] / st['latency_all_non_timeout_count']) if st['latency_all_non_timeout_count'] > 0 else None
                group_avg_latency_ok = int(st['latency_ok_sum'] / st['latency_ok_count']) if st['latency_ok_count'] > 0 else None
                rows.append(
                    (
                        provider_group,
                        model,
                        int(st['total']),
                        int(st['ok']),
                        int(st['broken']),
                        int(st['pending']),
                        f'{success_rate:.4f}' if success_rate is not None else 'n/a',
                        str(group_avg_latency_all_non_timeout) if group_avg_latency_all_non_timeout is not None else 'n/a',
                        str(group_avg_latency_ok) if group_avg_latency_ok is not None else 'n/a',
                    )
                )

            header = (
                'provider_group',
                'model',
                'total',
                'ok',
                'broken',
                'pending',
                'success_rate',
                'avg_latency_ms_all_non_timeout',
                'avg_latency_ms_ok_only',
            )
            col_widths = [len(h) for h in header]
            for row in rows:
                for i, cell in enumerate(row):
                    col_widths[i] = max(col_widths[i], len(str(cell)))

            def _fmt_row(cells: tuple[Any, ...]) -> str:
                return ' | '.join(str(cell).ljust(col_widths[i]) for i, cell in enumerate(cells))

            sep = '-+-'.join('-' * w for w in col_widths)
            lines.append('  ' + _fmt_row(header))
            lines.append('  ' + sep)
            for row in rows:
                lines.append('  ' + _fmt_row(row))

            return '\n'.join(lines)

api_recorder = APIStatusRecorder()

def _invoke_llm(
    model: str,
    messages: list[dict[str, str]],
    recorders: list[LLMCostRecorder],
    name: str,
) -> tuple[str, list[dict[str, Any]]]:
    # dt_str = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    resp = None
    try_count = 3
    broken_api_try_remain = try_count

    while broken_api_try_remain > 0:
        broken_api_try_remain -= 1
        try:
            client, real_model = init_openai_client(model)
            invoke_id = api_recorder.send(model=model)
            start_time = time.time()
            try:
                resp = client.chat.completions.create(
                    **build_chat_completion_kwargs(model=real_model, messages=messages, temperature=0),
                    stream=False,
                )
            except openai.APITimeoutError as e:
                raise APIStatusRecorder.BrokenAPI(f'API timeout: {e}')
            finish_time = time.time()
            api_recorder.receive(invoke_id=invoke_id, resp=resp)
            break
        except APIStatusRecorder.BrokenAPI as e:
            logger.warning(f'[LLM] API error: {e}. Retrying after a short delay...')
            time.sleep(5)
            continue
    if resp is None:
        raise RuntimeError(f'Failed to invoke LLM after {try_count} tries')
    message = resp.choices[0].message
    logger.info(f'[LLM] Finished: {model}, {sum(len(m["content"]) for m in messages)} -> {len(message.content or "")} chars in {finish_time - start_time:.0f}s')
    native_tool_calls = _extract_native_tool_calls(message)
    if len(native_tool_calls) > 0:
        logger.warning(
            f'[LLM] Provider-native function/tool calls detected and normalized into JSON tool_calls: '
            f'{json.dumps(native_tool_calls, ensure_ascii=False)}'
        )
    for recorder in recorders:
        recorder.add_usage_from_response(
            resp,
            model=model,
            name=name,
            start_time=start_time,
            end_time=finish_time,
        )
    assert message.content is not None, "LLM response content is None"
    return _strip_think_block(message.content), native_tool_calls

def _raw_decode_json(text: str) -> dict | json.JSONDecodeError:
    try:
        return safe_json_extract(text)
    except json.JSONDecodeError as e:
        try:
            return safe_json_extract(text.replace('\t', '    '))
        except json.JSONDecodeError as ee:
            return ee

def fix_json(json_text: str, error: json.JSONDecodeError, recorders: list[LLMCostRecorder]) -> dict | tuple[str, json.JSONDecodeError]:
    # Fix JSON with LLM by providing error metadata and local context near the error position.
    # Keep semantic payload unchanged; only repair JSON formatting so it can be parsed.
    context_radius = 400
    pos = max(0, min(getattr(error, 'pos', 0), len(json_text)))
    ctx_start = max(0, pos - context_radius)
    ctx_end = min(len(json_text), pos + context_radius)
    local_context = json_text[ctx_start:ctx_end]

    system_prompt = (
        'You are a JSON format repair assistant. '\
        'Your task is to repair malformed JSON syntax only. '\
        'Do not change semantics, keys, values, ordering, or text content except minimal escaping/quoting/comma/bracket fixes required for valid JSON. '\
        'Output only the full repaired JSON text. Do not output markdown or explanations.'
    )
    user_prompt = (
        f'JSON decode error: {error.msg}\n'
        f'line={error.lineno}, col={error.colno}, pos={error.pos}\n\n'
        f'Error-near context (slice [{ctx_start}:{ctx_end}]):\n'
        f'{local_context}\n\n'
        f'Original full JSON text:\n{json_text}'
    )

    logger.debug(f'[json-fix] Attempting to fix JSON decode error with LLM. Context slice [{ctx_start}:{ctx_end}] with length {len(local_context)}. Original JSON length: {len(json_text)}.')
    debug_recorder = LLMCostRecorder()
    try:
        fixed_text, _ = _invoke_llm(
            model=SERVICE_MODELS['fix_json'],
            messages=[
                {'role': 'system', 'content': system_prompt},
                {'role': 'user', 'content': user_prompt},
            ],
            recorders=recorders + [debug_recorder],
            name='json_fix',
        )
        logger.debug(f'[json-fix] JSON fix attempt costs {debug_recorder.total_cost*1e3:.2f}m$')
    except Exception as e:
        logger.warning(f'[json-fix] LLM invoke failed: {type(e).__name__}: {e}')
        raise e
        return json_text, error

    result = _raw_decode_json(fixed_text)
    if isinstance(result, dict):
        return result
    elif result is None:
        logger.warning(f'Text is fixed into a "null" JSON object. Text: {json_text}')
        return result
    elif isinstance(result, json.JSONDecodeError):
        return fixed_text, result
    raise RuntimeError(f'Unexpected result type: {type(result)}')

def decode_json(text: str, recorders: list[LLMCostRecorder], n_fix_try: int = 1) -> dict:
    """
    Attempt to decode JSON from the given text. If decoding fails, try to fix common issues and decode again.
    Returns the decoded JSON object, or a JSONDecodeError if all attempts fail.
    """
    result = _raw_decode_json(text)
    if isinstance(result, dict):
        return result
    elif isinstance(result, json.JSONDecodeError):
        error = result
        for _ in range(n_fix_try):
            res = fix_json(text, error, recorders=recorders)
            if isinstance(res, dict) or res is None:
                return res
            else:
                text, error = res
        raise RuntimeError(f"Failed to decode JSON after {n_fix_try} fix attempts. Last error: {error}") from error
    else:
        raise RuntimeError(f"Unexpected result type: {type(result)}")

def invoke_llm_json(
    model: str,
    messages: list[dict[str, str]],
    recorders: list[LLMCostRecorder],
    name: str = 'untitled-invoke',
    invoke_try: int = 1,
    json_fix_try: int = 0,
    no_exception: bool = False
) -> dict | None:
    text = ""
    for _ in range(invoke_try):  # retry loop for robustness
        text, native_tool_calls = _invoke_llm(
            model=model,
            messages=messages,
            recorders=recorders,
            name=name,
        )
        parsed = decode_json(text, recorders=recorders, n_fix_try=json_fix_try)
        if isinstance(parsed, json.JSONDecodeError):
            continue
        if len(native_tool_calls) > 0:
            current_calls = parsed.get('tool_calls')
            if not isinstance(current_calls, list):
                current_calls = []
            current_calls.extend(native_tool_calls)
            parsed['tool_calls'] = current_calls
        return parsed
    if no_exception:
        return None
    else:
        raise RuntimeError(f'Failed to get valid JSON response from LLM after {invoke_try} attempts.\n'
                        f'\nMessages:\n{messages}\n'
                        f'\nResponse:\n{text}\n')


def safe_json_extract(text: str) -> dict:
    """
    Strict parse; if model adds extra text, attempt to recover by extracting the outermost {...}.
    """
    try:
        return json.loads(text)
    except Exception:
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end != -1 and end > start:
            return json.loads(text[start : end + 1])
        raise


def _load_or_init_step1_process(save_file: str, model: str, init_messages: list[dict]) -> dict:
    """
    step1_process is the source of truth for resume.
    If file does not exist, initialize it with prompt messages and empty exception_list.
    """
    if os.path.exists(save_file):
        with open(save_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        assert model == data['model']
        if 'messages' not in data or not isinstance(data['messages'], list):
            raise RuntimeError(f'Invalid process file (missing messages): {save_file}')
        if 'step' not in data or not isinstance(data['step'], int):
            raise RuntimeError(f'Invalid process file (missing step): {save_file}')
        if 'exception_list' not in data or not isinstance(data['exception_list'], list):
            data['exception_list'] = []
            with open(save_file, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        step = data['step']
        logger.info(f"[step1] Resuming to run step {step} from {save_file} (finished step {step} already)")
        return data

    data = {
        'step': 0,
        'model': model,
        'messages': init_messages,
        'exception_list': [],
    }
    with open(save_file, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    logger.info(f"[step1] Initialized process file: {save_file}")
    return data


def _get_last_assistant_json(messages: list[dict]) -> dict | None:
    for message in reversed(messages):
        if message.get('role') != 'assistant':
            continue
        content = message.get('content', '')
        try:
            parsed = json.loads(content)
        except Exception:
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


def _chat_toolcalls_loop(
    model: str,
    messages: list[dict],
    dispatcher: ToolDispatcher,
    save_file: str,
    recorder: LLMCostRecorder,
    max_steps: int = 12
) -> dict:
    """
    Tool-usage loop driven by the tool_calls JSON protocol.
        Each assistant turn MUST be a JSON object with:
            - analysis_text
            - tool_calls
            - ven_list

    Terminates when tool_calls == [] and returns that final parsed object.
    """
    process_data = _load_or_init_step1_process(save_file, model, messages)

    while process_data['step'] < max_steps:
        messages = process_data['messages']
        last_assistant = _get_last_assistant_json(messages)
        if (
            process_data['step'] >= 1
            and isinstance(last_assistant, dict)
            and isinstance(last_assistant.get('tool_calls'), list)
            and len(last_assistant['tool_calls']) == 0
        ):
            logger.success("[step1] Model terminated (tool_calls empty).")
            return last_assistant

        step = process_data['step'] + 1
        logger.success(f"[step1] Step {step} | messages={len(messages)}")

        try:
            parsed = invoke_llm_json(model, messages, [recorder], name=f'step1_it{step}')

            # Validate schema minimally
            if not isinstance(parsed, dict):
                raise RuntimeError("Model output is not a JSON object.")
            for k in ("analysis_text", "tool_calls", "ven_list"):
                if k not in parsed:
                    raise RuntimeError(f"Model output JSON missing key: {k}")

            tool_calls = parsed.get("tool_calls")
            if not isinstance(tool_calls, list):
                raise RuntimeError("tool_calls must be a list")

            new_messages = list(messages)
            new_messages.append(
                {"role": "assistant", "content": json.dumps(parsed, ensure_ascii=False)}
            )

            # Execute tool calls and prepare results
            if len(tool_calls) > 0:
                tool_results: list[dict[str, Any]] = []
                for call in tool_calls:
                    tool_name = call.get("tool_name")
                    arguments = call.get("arguments", {})

                    try:
                        if tool_name not in FuncJoern.DOCS.keys():
                            raise ValueError(f"Unknown tool_name: {tool_name}")
                        if not isinstance(arguments, dict):
                            raise ValueError("arguments must be a JSON object")

                        out_str = dispatcher.call(tool_name, arguments)

                        tool_results.append(
                            {
                                "tool_name": tool_name,
                                "arguments": arguments,
                                "ok": True,
                                "output": out_str,
                            }
                        )
                    except FileNotFoundError as e:
                        tool_results.append(
                            {
                                "tool_name": tool_name,
                                "arguments": arguments,
                                "ok": False,
                                "error": f'{type(e).__name__}: {str(e)}',
                                # "traceback": "".join(traceback.format_exception(e)),
                            }
                        )
                    except Exception as e:
                        raise e

                new_messages.append(
                    {
                        "role": "user",
                        "content": json.dumps(
                            {"tool_results": tool_results}, ensure_ascii=False
                        ),
                    }
                )

            # Only commit this iteration when all steps succeed.
            process_data['messages'] = new_messages
            process_data['step'] = step
            with open(save_file, "w", encoding="utf-8") as f:
                json.dump(process_data, f, ensure_ascii=False, indent=2)

        except Exception as e:
            process_data.setdefault('exception_list', []).append(
                {
                    'step': step,
                    'error_type': type(e).__name__,
                    'error': str(e),
                    'traceback': ''.join(traceback.format_exception(e)),
                    'time': datetime.now().isoformat(),
                }
            )
            with open(save_file, "w", encoding="utf-8") as f:
                json.dump(process_data, f, ensure_ascii=False, indent=2)
            raise

    raise RuntimeError(
        f"Exceeded max_steps={max_steps} without termination (tool_calls never empty)."
    )

def fix_to_ven_list(
    iteration: int,
    vi: VulnerabilityInfo, joern_id: int, model: str,
    recorder: LLMCostRecorder
) -> list[VEN]:
    """
    Given a VulnerabilityInfo (with CVE description and patch),
    orchestrate an LLM using the tool_calls JSON protocol to fetch related code and produce a list of VEN objects.

    Returns: list[VEN]
    """
    cve_id = vi.cve.cve_id

    if iteration == 0:
        # Construct initial messages
        vulnerability_text = (
            f"# Vulnerability Details\n"
            f"(Notice: Focus on the vulnerability described below)\n"
            f"CVE ID: {vi.cve.cve_id}\n"
            f"Description: {vi.cve.description}\n"
            f"The CWE it belongs to: \n"
            + "\n".join([f"- {desc}" for desc in vi.cve.old_cwe_descriptions])
            + "\n"
            + f"Patch Diff:\n{vi.fix.patch}\n"
        )

        reference_text = (
            "# Reference Information from Webpages\n"
        )
        with open(os.path.join(data_dir, "ref_info_summary", f"{cve_id}.txt"), "r", encoding="utf-8") as f:
            ref_info_summary = '\n'.join(f.readlines()[1:]).strip()  # Skip the first line which is the LLM cost record
        reference_text += ref_info_summary
       

        messages = [
            {"role": "system", "content": SYSTEM_PROMPT_TOOLCALLS},
            {"role": "user", "content": vulnerability_text},
            {"role": "user", "content": reference_text},
        ]
    else:
        # Load from existing messages
        with open(os.path.join(data_dir, "step1_process", f"{cve_id}_{iteration-1}.json"), "r", encoding="utf-8") as f:
            process = json.load(f)
        messages = process['messages']
        
        # Add additional content learn from detection
        with open(os.path.join(data_dir, "reason", f"{cve_id}_{iteration-1}.json"), "r", encoding="utf-8") as f:
            reason_data = json.load(f)
            detection_result = reason_data['detection_result']
            analysis = reason_data['analysis']
        analysis_text = f'''
# Vulnerability Detection Performance and Reason Analysis
The context is provided to LLMs for detecting vulnerabilities, the result is not ideal and we find that code context still lacks.
Please continue extracting code context. Here is the detection performance and analysis.
 
## Vulnerability Walkthrough
{analysis["vulnerability_walkthrough"]}

## Detection Result
{...}

## Detection Performance Summary
{analysis["detection_performance_summary"]}

## Failure Analysis
{analysis["failure_analysis"]}

## Failure Categorization
{analysis["failure_categorization"]}

'''.strip()
        messages.append({"role": "user", "content": f"Additional detection data:\n{analysis_text}"})

    print(f"{joern_id}|{cve_id}| Start joern")
    joern = FuncJoern(joern_id, vi.frozen_repo, vuln_or_fixed="vuln")
    print(f"{joern_id}|{cve_id}| Run start()")
    joern.start()
    dispatcher = ToolDispatcher(joern)

    print(f"{joern_id}|{cve_id}| Start LLM chat (tool_calls protocol)")
    os.makedirs(os.path.join(data_dir, "step1_process"), exist_ok=True)
    final_parsed = _chat_toolcalls_loop(
        model=model,
        messages=messages,
        dispatcher=dispatcher,
        recorder=recorder,
        max_steps=12,
        save_file=os.path.join(data_dir, "step1_process", f"{cve_id}_{iteration}.json")
    )

    ven_raw = final_parsed.get("ven_list", [])
    if "ven_list" not in final_parsed or not isinstance(ven_raw, list):
        raise RuntimeError("Model final JSON does not contain 'ven_list' as a list.")

    ven_list: list[VEN] = []
    try:
        for item in ven_raw:
            file_path = item["file_path"]
            start_line_number = int(item["start_line_number"])
            code_snippet = item["code_snippet"]
            contribution = item["contribution"]
            ven_type = item["ven_type"]
            if ven_type not in ("KEY", "ASSOCIATED"):
                raise ValueError(f'Invalid ven_type: {ven_type}')

            key_operation = item.get("key_operation")
            api_name = item.get("api_name")
            api_source = item.get("api_source")
            api_name_expressiveness = item.get("api_name_expressiveness")
            if ven_type == "KEY":
                if not isinstance(key_operation, str) or not key_operation:
                    raise ValueError('KEY VEN must include non-empty "key_operation"')
                if not isinstance(api_name, str) or not api_name:
                    raise ValueError('KEY VEN must include non-empty "api_name"')
                if api_source not in VEN.API_SOURCES:
                    raise ValueError(
                        'KEY VEN must include valid "api_source": '
                        + ', '.join(sorted(VEN.API_SOURCES))
                    )
                if api_name_expressiveness not in VEN.API_NAME_EXPRESSIVENESS_VALUES:
                    raise ValueError(
                        'KEY VEN must include valid "api_name_expressiveness": '
                        + ', '.join(sorted(VEN.API_NAME_EXPRESSIVENESS_VALUES))
                    )
            else:
                key_operation = None
                api_name = None
                api_source = None
                api_name_expressiveness = None

            ven_list.append(
                VEN(
                    file_path=file_path,
                    start_line_number=start_line_number,
                    code_snippet=code_snippet,
                    contribution=contribution,
                    ven_type=ven_type,
                    key_operation=key_operation,
                    api_name=api_name,
                    api_source=api_source,
                    api_name_expressiveness=api_name_expressiveness,
                )
            )
    except Exception as e:
        raise RuntimeError(f"Failed to parse VEN objects from model output: {e}")

    validate_ven_chain(ven_list)

    return ven_list


def step1(task_id: str, joern_id: int, recorder: LLMCostRecorder):
    cve_id, it = task_id.split('_')
    print(f"{joern_id}|{cve_id}| Load vi")
    vi = VulnerabilityInfo.load_data(cve_id)
     
    
    ven_results = fix_to_ven_list(
        int(it), vi, joern_id, model=SERVICE_MODELS['step1'], recorder=recorder
    )

    for idx, ven in enumerate(ven_results, start=1):
        prefix = f"[{ven.ven_type}]" if ven.ven_type is not None else ""
        key_desc = ""
        if ven.ven_type == "KEY":
            key_desc = (
                f"\nKey Operation: {ven.key_operation}"
                f"\nAPI Name: {ven.api_name}"
                f"\nAPI Source: {ven.api_source}"
                f"\nAPI Name Expressiveness: {ven.api_name_expressiveness}"
            )
        logger.info(
            f"[VEN {idx}] {prefix} At file {ven.file_path} line {ven.start_line_number}:{key_desc}\n"
            f"Code:\n"
            "| " + "\n| ".join(ven.code_snippet.split("\n")) + "\n"
            f"Explanation:\n"
            "| " + "\n| ".join(ven.contribution.split("\n"))
        )

    step1_result_dir = os.path.join(data_dir, "step1_results")
    os.makedirs(step1_result_dir, exist_ok=True)
    result_path = os.path.join(step1_result_dir, f"{task_id}.json")
    with open(result_path, "w") as f:
        json.dump(
            [ven.to_dict() for ven in ven_results], f, indent=4, ensure_ascii=False
        )

class Step1(Process):
    OPERATION_NAME = "step1"
    RESULT_NAME = "step1_results"
    JOERN_ID_BASE = 12

    def _run(self, task_id: str) -> None:
        joern_id = self.tid + self.JOERN_ID_BASE
        step1(task_id, joern_id, self.llm_recorder)
    
    def _finalize(self, task_id: str) -> None:
        joern_id = self.tid + self.JOERN_ID_BASE
        Joern.kill(joern_id)
