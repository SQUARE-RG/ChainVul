from __future__ import annotations

import argparse
import bisect
import json
import os
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Set, Tuple

from tree_sitter import Language, Parser


SUPPORTED_LANGUAGES = {"c", "cpp", "java"}

DEFAULT_COMPONENT_KINDS = {
    "class",
    "function",
    "struct",
    "typedef",
    "global_variable",
    "macro",
    "comment",
    "other",
}


EXTENSION_TO_LANGUAGE = {
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hh": "cpp",
    ".hxx": "cpp",
    ".java": "java",
    # ".groovy": "java",
}


NODE_TYPES_BY_LANGUAGE = {
    "c": {
        "class": set(),
        "function": {"function_definition"},
        "struct": {"struct_specifier"},
        "typedef": {"type_definition"},
        "global_variable": {"declaration"},
        "macro": {
            "preproc_def",
            "preproc_function_def",
            "preproc_call",
            "preproc_if",
            "preproc_ifdef",
            "preproc_ifndef",
            "preproc_else",
            "preproc_elif",
            "preproc_include",
        },
        "comment": {"comment"},
    },
    "cpp": {
        "class": {"class_specifier"},
        "function": {"function_definition"},
        "struct": {"struct_specifier"},
        "typedef": {"type_definition", "alias_declaration"},
        "global_variable": {"declaration"},
        "macro": {
            "preproc_def",
            "preproc_function_def",
            "preproc_call",
            "preproc_if",
            "preproc_ifdef",
            "preproc_ifndef",
            "preproc_else",
            "preproc_elif",
            "preproc_include",
        },
        "comment": {"comment"},
    },
    "java": {
        "class": {
            "class_declaration",
            "interface_declaration",
            "enum_declaration",
            "record_declaration",
            "annotation_type_declaration",
        },
        "function": {
            "method_declaration",
            "constructor_declaration",
            "compact_constructor_declaration",
        },
        "struct": set(),
        "typedef": set(),
        "global_variable": set(),
        "macro": set(),
        "comment": {"line_comment", "block_comment", "comment"},
    },
}


class TreeSitterPartitionError(Exception):
    pass


@dataclass(frozen=True)
class CodeSegment:
    id: str
    kind: str
    start_byte: int
    end_byte: int
    start_line: int
    start_column: int
    end_line: int
    end_column: int
    text: str
    parent_id: Optional[str] = None
    is_repeated: bool = False


@dataclass
class PartitionResult:
    file_path: str
    language: str
    coverage_segments: List[CodeSegment]
    logical_segments: List[CodeSegment]
    repeated_functions: List[CodeSegment]

    def to_dict(self) -> dict:
        return {
            "file_path": self.file_path,
            "language": self.language,
            "coverage_segments": [asdict(s) for s in self.coverage_segments],
            "logical_segments": [asdict(s) for s in self.logical_segments],
            "repeated_functions": [asdict(s) for s in self.repeated_functions],
        }


@dataclass(frozen=True)
class _LineIndex:
    line_starts: List[int]
    source_length: int

    @classmethod
    def from_source(cls, source: bytes) -> "_LineIndex":
        starts = [0]
        for i, b in enumerate(source):
            if b == 0x0A:
                starts.append(i + 1)
        return cls(line_starts=starts, source_length=len(source))

    def line_col(self, byte_index: int) -> tuple[int, int]:
        line_idx = bisect.bisect_right(self.line_starts, byte_index) - 1
        line_start = self.line_starts[max(0, line_idx)]
        return line_idx + 1, (byte_index - line_start) + 1

    def line_start_byte(self, line: int) -> int:
        if line <= 1:
            return self.line_starts[0]
        if line > len(self.line_starts):
            return self.source_length
        return self.line_starts[line - 1]

    def line_end_byte_exclusive(self, line: int) -> int:
        if line < 1:
            return self.line_starts[0]
        if line >= len(self.line_starts):
            return self.source_length
        return self.line_starts[line]

    def byte_at_line_col(self, line: int, column: int) -> int:
        start = self.line_start_byte(line)
        end = self.line_end_byte_exclusive(line)
        offset = max(0, column - 1)
        return min(start + offset, end)


_LANGUAGE_CACHE: Dict[str, Language] = {}
_FILE_PARTITION_CACHE: Dict[Tuple[str, Optional[str], float, int], tuple[bytes, _LineIndex, PartitionResult]] = {}


def detect_language_from_extension(file_path: str) -> str:
    ext = os.path.splitext(file_path)[1].lower()
    language = EXTENSION_TO_LANGUAGE.get(ext)
    if language is None:
        raise TreeSitterPartitionError(
            f"Unsupported file extension: {ext}. Supported: {sorted(EXTENSION_TO_LANGUAGE)}"
        )
    return language


def _load_tree_sitter_language(language: str) -> Language:
    if language in _LANGUAGE_CACHE:
        return _LANGUAGE_CACHE[language]

    try:
        if language == "c":
            import tree_sitter_c as lang_module
        elif language == "cpp":
            import tree_sitter_cpp as lang_module
        elif language == "java":
            import tree_sitter_java as lang_module
        else:
            raise RuntimeError(f"Unsupported language: {language}")
    except ImportError as exc:
        raise RuntimeError(
            "Missing tree-sitter grammar package. Please install tree-sitter-c, "
            "tree-sitter-cpp, tree-sitter-java."
        ) from exc

    ts_lang = Language(lang_module.language())
    _LANGUAGE_CACHE[language] = ts_lang
    return ts_lang


def _build_parser(ts_language: Language) -> Parser:
    try:
        return Parser(ts_language)
    except TypeError:
        parser = Parser()
        if hasattr(parser, "set_language"):
            parser.set_language(ts_language)
        else:
            parser.language = ts_language
        return parser


def _make_segment(
    source: bytes,
    line_index: _LineIndex,
    kind: str,
    start_byte: int,
    end_byte: int,
    *,
    parent_id: Optional[str] = None,
    is_repeated: bool = False,
) -> CodeSegment:
    start_line, start_column = line_index.line_col(start_byte)
    end_line, end_column = line_index.line_col(end_byte)
    segment_id = f"{kind}:{start_byte}:{end_byte}"
    if is_repeated and parent_id:
        segment_id = f"{segment_id}:in:{parent_id}"
    text = source[start_byte:end_byte].decode("utf-8", errors="replace")
    return CodeSegment(
        id=segment_id,
        kind=kind,
        start_byte=start_byte,
        end_byte=end_byte,
        start_line=start_line,
        start_column=start_column,
        end_line=end_line,
        end_column=end_column,
        text=text,
        parent_id=parent_id,
        is_repeated=is_repeated,
    )


def _overlap(a: CodeSegment, b: CodeSegment) -> bool:
    return a.start_byte < b.end_byte and b.start_byte < a.end_byte


def _contains(outer: CodeSegment, inner: CodeSegment) -> bool:
    return outer.start_byte <= inner.start_byte and inner.end_byte <= outer.end_byte


def _has_ancestor_type(node, type_names: Set[str]) -> bool:
    cur = node.parent
    while cur is not None:
        if cur.type in type_names:
            return True
        cur = cur.parent
    return False


def _is_global_variable_declaration(node, language: str) -> bool:
    if language not in {"c", "cpp"}:
        return False
    if node.type != "declaration":
        return False

    if _has_ancestor_type(
        node,
        {
            "function_definition",
            "class_specifier",
            "struct_specifier",
            "enum_specifier",
            "parameter_list",
            "for_statement",
            "while_statement",
            "do_statement",
            "if_statement",
            "switch_statement",
            "lambda_expression",
        },
    ):
        return False

    return True


def _collect_logical_segments(source: bytes, tree, language: str, line_index: _LineIndex) -> List[CodeSegment]:
    node_types = NODE_TYPES_BY_LANGUAGE[language]
    seen = set()
    collected: List[CodeSegment] = []

    stack = [tree.root_node]
    while stack:
        node = stack.pop()

        for child in reversed(node.children):
            stack.append(child)

        for kind, type_set in node_types.items():
            if node.type not in type_set:
                continue
            if kind == "global_variable" and not _is_global_variable_declaration(node, language):
                continue
            key = (kind, node.start_byte, node.end_byte)
            if key in seen:
                break
            seen.add(key)
            collected.append(
                _make_segment(
                    source,
                    line_index,
                    kind,
                    node.start_byte,
                    node.end_byte,
                )
            )
            break

    collected.sort(key=lambda s: (s.start_byte, s.end_byte, s.kind))
    return collected


def _select_coverage_segments(source: bytes, line_index: _LineIndex, logical_segments: List[CodeSegment]) -> tuple[List[CodeSegment], List[CodeSegment], List[CodeSegment]]:
    containers = [s for s in logical_segments if s.kind in {"class", "struct"}]
    others = [s for s in logical_segments if s.kind not in {"class", "struct"}]

    selected: List[CodeSegment] = []
    for seg in sorted(containers, key=lambda s: (s.start_byte, -(s.end_byte - s.start_byte))):
        if any(_overlap(seg, x) for x in selected):
            continue
        selected.append(seg)

    for seg in sorted(others, key=lambda s: (s.start_byte, s.end_byte - s.start_byte)):
        if any(_overlap(seg, x) for x in selected):
            continue
        selected.append(seg)

    selected.sort(key=lambda s: (s.start_byte, s.end_byte))

    coverage: List[CodeSegment] = []
    cursor = 0
    for seg in selected:
        if cursor < seg.start_byte:
            coverage.append(_make_segment(source, line_index, "other", cursor, seg.start_byte))
        coverage.append(seg)
        cursor = max(cursor, seg.end_byte)
    if cursor < len(source):
        coverage.append(_make_segment(source, line_index, "other", cursor, len(source)))

    if not coverage and len(source) > 0:
        coverage = [_make_segment(source, line_index, "other", 0, len(source))]

    repeated_functions: List[CodeSegment] = []
    functions = [s for s in logical_segments if s.kind == "function"]
    coverage_containers = [s for s in selected if s.kind in {"class", "struct"}]

    for func in functions:
        parent_candidates = [c for c in coverage_containers if _contains(c, func)]
        if not parent_candidates:
            continue
        parent = min(parent_candidates, key=lambda c: c.end_byte - c.start_byte)
        repeated_functions.append(
            _make_segment(
                source,
                line_index,
                "function",
                func.start_byte,
                func.end_byte,
                parent_id=parent.id,
                is_repeated=True,
            )
        )

    return coverage, selected, repeated_functions


def _add_covered_interval(
    covered: List[Tuple[int, int]],
    interval: Tuple[int, int],
) -> List[Tuple[int, int]]:
    if interval[0] >= interval[1]:
        return covered

    merged: List[Tuple[int, int]] = []
    inserted = False
    start, end = interval

    for cur_start, cur_end in covered:
        if cur_end < start:
            merged.append((cur_start, cur_end))
            continue
        if end < cur_start:
            if not inserted:
                merged.append((start, end))
                inserted = True
            merged.append((cur_start, cur_end))
            continue
        start = min(start, cur_start)
        end = max(end, cur_end)

    if not inserted:
        merged.append((start, end))
    return merged


def _is_interval_fully_covered(
    covered: List[Tuple[int, int]],
    interval: Tuple[int, int],
) -> bool:
    target_start, target_end = interval
    if target_start >= target_end:
        return True

    cursor = target_start
    for cur_start, cur_end in covered:
        if cur_end <= cursor:
            continue
        if cur_start > cursor:
            return False
        cursor = max(cursor, cur_end)
        if cursor >= target_end:
            return True
    return cursor >= target_end


def _zone_to_byte_range(
    line_index: _LineIndex,
    start_line: int,
    end_line: int,
    start_column: int,
    end_column: int,
) -> Tuple[int, int]:
    if end_line < start_line:
        start_line, end_line = end_line, start_line
        start_column, end_column = end_column, start_column

    start_byte = line_index.byte_at_line_col(start_line, max(1, start_column))
    if end_line > start_line and end_column <= 1:
        end_byte = line_index.line_end_byte_exclusive(end_line)
    else:
        end_byte = line_index.byte_at_line_col(end_line, max(1, end_column))
        if end_byte <= start_byte:
            end_byte = line_index.line_end_byte_exclusive(end_line)

    start_byte = max(0, min(start_byte, line_index.source_length))
    end_byte = max(start_byte, min(end_byte, line_index.source_length))
    return start_byte, end_byte


def _load_partition_for_file(
    file_path: str,
    language: Optional[str] = None,
) -> tuple[bytes, _LineIndex, PartitionResult]:
    with open(file_path, "rb") as f:
        source_bytes = f.read()
    result = partition_source_code(source_bytes, file_path=file_path, language=language)
    line_index = _LineIndex.from_source(source_bytes)
    return (source_bytes, line_index, result)


def find_overlapping_components_in_file(
    file_path: str,
    start_line: int,
    end_line: int,
    start_column: int = 1,
    end_column: int = 1,
    language: Optional[str] = None,
    include_kinds: Optional[Set[str]] = None,
) -> CodeSegment:
    merged_segment, _ = find_overlapping_components_detail_in_file(
        file_path=file_path,
        start_line=start_line,
        end_line=end_line,
        start_column=start_column,
        end_column=end_column,
        language=language,
        include_kinds=include_kinds,
    )
    return merged_segment


def find_overlapping_components_detail_in_file(
    file_path: str,
    start_line: int,
    end_line: int,
    start_column: int = 1,
    end_column: int = 1,
    language: Optional[str] = None,
    include_kinds: Optional[Set[str]] = None,
) -> Tuple[CodeSegment, List[CodeSegment]]:
    _, line_index, result = _load_partition_for_file(file_path, language=language)

    kinds = include_kinds or DEFAULT_COMPONENT_KINDS
    candidates = [
        s
        for s in result.logical_segments
        if s.kind in kinds
    ]
    if "other" in kinds:
        candidates.extend([s for s in result.coverage_segments if s.kind == "other"])

    zone_start, zone_end = _zone_to_byte_range(
        line_index=line_index,
        start_line=start_line,
        end_line=end_line,
        start_column=start_column,
        end_column=end_column,
    )

    overlapping_candidates = [
        s
        for s in candidates
        if s.start_byte < zone_end and zone_start < s.end_byte
    ]
    overlapping_candidates.sort(key=lambda s: (s.end_byte - s.start_byte, s.start_byte, s.end_byte))

    selected: List[CodeSegment] = []
    covered_intervals: List[Tuple[int, int]] = []

    # If zone intersects function(s), pre-include them before applying
    # fine-grained greedy coverage for the remaining uncovered intervals.
    overlapping_functions = [
        s
        for s in overlapping_candidates
        if s.kind == "function"
    ]
    
    # print(f'Focused Zone: {file_path}\n({start_line}:{start_column} - {end_line}:{end_column}), byte range: ({zone_start} - {zone_end})')
    # print(f'Overlapping functions: {[f"{s.kind}({s.start_line}:{s.start_column}-{s.end_line}:{s.end_column})" for s in overlapping_functions]}')
    
    # Select functions first: make sure if the zone overlaps with any part of a function, the entire function is included as context.
    for func in sorted(overlapping_functions, key=lambda s: (s.start_byte, s.end_byte)):
        selected.append(func)
        overlap_start = max(func.start_byte, zone_start)
        overlap_end = min(func.end_byte, zone_end)
        covered_intervals = _add_covered_interval(covered_intervals, (overlap_start, overlap_end))

    # Select other components from small to large: make sure the inner component are selected if a small component is a part of another.
    for seg in overlapping_candidates:
        overlap_start = max(seg.start_byte, zone_start)
        overlap_end = min(seg.end_byte, zone_end)
        overlap_interval = (overlap_start, overlap_end)
        if _is_interval_fully_covered(covered_intervals, overlap_interval):
            continue
        selected.append(seg)
        covered_intervals = _add_covered_interval(covered_intervals, overlap_interval)

    # print(f'Selected components: {[f"{s.kind}({s.start_line}:{s.start_column}-{s.end_line}:{s.end_column})" for s in selected]}')
    
    # We have "other" componets, so the code range must be continious
    # Check continious here
    assert len(selected) > 0, "There should be at least one selected segment since the zone overlaps with some code"
    selected.sort(key=lambda s: (s.start_byte, s.end_byte, s.kind))
    current_end = selected[0].end_byte
    for sel in selected[1:]:
        if sel.start_byte > current_end + 1:
            raise RuntimeError(
                f"Non-continuous segments detected in file {file_path} for zone "
                f"({start_line}:{start_column} - {end_line}:{end_column}). "
                f"Current segment ({sel.start_line}:{sel.start_column} - {sel.end_line}:{sel.end_column}) is not continuous with previous segments."
                f"File: {file_path}"
            )
        current_end = max(current_end, sel.end_byte)
        
    start_byte = selected[0].start_byte
    end_byte = current_end
    
    # Now that the range is continuous, we can merge them into one
    merged_segment = CodeSegment(
        id=f"component_zone:{file_path}:{zone_start}:{zone_end}",
        kind="component_zone",
        start_byte=start_byte,
        end_byte=end_byte,
        start_line=line_index.line_col(start_byte)[0],
        start_column=line_index.line_col(start_byte)[1],
        end_line=line_index.line_col(end_byte)[0],
        end_column=line_index.line_col(end_byte)[1],
        text='',
    )
    return merged_segment, selected


def partition_source_code(source_bytes: bytes, file_path: str, language: Optional[str] = None) -> PartitionResult:
    lang = language or detect_language_from_extension(file_path)
    if lang not in SUPPORTED_LANGUAGES:
        raise RuntimeError(f"Known extension, unsupport language: {lang}")

    ts_language = _load_tree_sitter_language(lang)
    parser = _build_parser(ts_language)
    tree = parser.parse(source_bytes)

    line_index = _LineIndex.from_source(source_bytes)
    logical_segments = _collect_logical_segments(source_bytes, tree, lang, line_index)
    coverage_segments, _, repeated_functions = _select_coverage_segments(
        source_bytes, line_index, logical_segments
    )

    return PartitionResult(
        file_path=file_path,
        language=lang,
        coverage_segments=coverage_segments,
        logical_segments=logical_segments,
        repeated_functions=repeated_functions,
    )


def partition_file(file_path: str, language: Optional[str] = None) -> PartitionResult:
    with open(file_path, "rb") as f:
        source_bytes = f.read()
    return partition_source_code(source_bytes, file_path=file_path, language=language)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Partition C/C++/Java source into non-overlapping coverage segments plus repeated class methods."
    )
    parser.add_argument("file", help="Source file path")
    parser.add_argument(
        "--language",
        choices=sorted(SUPPORTED_LANGUAGES),
        default=None,
        help="Optional language override. Defaults to extension-based detection.",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="Compact JSON output.",
    )
    return parser


def main() -> int:
    parser = _build_arg_parser()
    args = parser.parse_args()

    result = partition_file(args.file, language=args.language)
    if args.compact:
        print(json.dumps(result.to_dict(), ensure_ascii=False, separators=(",", ":")))
    else:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
