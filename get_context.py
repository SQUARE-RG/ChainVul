from __future__ import annotations
import os
import json
import re
import threading
from collections import defaultdict
from loguru import logger
from tqdm import tqdm
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple, Iterable

from vepe.base import data_dir, project_dir, read_lines_with_auto_encoding
from vepe.process import Process
from vepe.processor.base import FrozenRepo, VulnerabilityInfo
from vepe.static.joern import Joern
from vepe.utils.threads import run_tasks_with_threads
from vepe.utils.error import handle_error
from step2 import CodeZone, Step2, find_overlapping_components, merge_overlapping_zones


@dataclass
class FileStatus:
    old_path: str
    new_path: Optional[str]
    status: str

@dataclass
class Hunk:
    old_start: int
    old_len: int
    new_start: int
    new_len: int
    lines: List[str]


def parse_unified_diff(patch_text: str) -> Tuple[
    Dict[str, FileStatus],
    Dict[str, List[Hunk]]
]:
    lines = patch_text.splitlines()

    file_status_map: Dict[str, FileStatus] = {}
    file_hunks_map: Dict[str, List[Hunk]] = {}

    diff_header_re = re.compile(r'^diff --git a/(.+?) b/(.+)$')
    hunk_header_re = re.compile(r'^@@ -(\d+),?(\d*) \+(\d+),?(\d*) @@')

    current_old_path: Optional[str] = None
    current_new_path: Optional[str] = None
    current_status: str = 'normal'
    in_hunk = False
    current_hunk: Optional[Hunk] = None

    deleted_file = False
    new_file = False
    old_is_dev_null = False
    renamed_from: Optional[str] = None
    renamed_to: Optional[str] = None

    def flush_file():
        nonlocal current_old_path, current_new_path, current_status
        nonlocal deleted_file, new_file, old_is_dev_null, renamed_from, renamed_to

        if current_old_path is None:
            return

        if deleted_file or (current_new_path is None):
            status = 'deleted'
            new_path_final: Optional[str] = None
        elif new_file or old_is_dev_null:
            status = 'new'
            new_path_final = current_new_path
        elif renamed_from and renamed_to:
            status = 'renamed'
            new_path_final = renamed_to
        else:
            status = 'normal'
            new_path_final = current_new_path

        file_status_map[current_old_path] = FileStatus(
            old_path=current_old_path,
            new_path=new_path_final,
            status=status,
        )

        current_old_path = None
        current_new_path = None
        current_status = 'normal'
        deleted_file = False
        new_file = False
        old_is_dev_null = False
        renamed_from = None
        renamed_to = None

    for line in lines:
        m = diff_header_re.match(line)
        if m:
            if current_old_path is not None:
                flush_file()
            current_old_path, current_new_path = m.group(1), m.group(2)
            file_hunks_map.setdefault(current_old_path, [])
            in_hunk = False
            current_hunk = None
            continue

        if current_old_path is not None:
            if line.startswith('deleted file mode'):
                deleted_file = True
                continue
            if line.startswith('new file mode'):
                new_file = True
                continue
            if line.startswith('--- /dev/null'):
                old_is_dev_null = True
                new_file = True
                continue
            if line.startswith('+++ /dev/null'):
                deleted_file = True
                continue
            if line.startswith('rename from '):
                renamed_from = line[len('rename from '):].strip()
                continue
            if line.startswith('rename to '):
                renamed_to = line[len('rename to '):].strip()
                continue

        # hunk header
        m = hunk_header_re.match(line)
        if m and current_old_path is not None:
            in_hunk = True
            old_start = int(m.group(1))
            old_len = int(m.group(2) or '1')
            new_start = int(m.group(3))
            new_len = int(m.group(4) or '1')

            current_hunk = Hunk(
                old_start=old_start,
                old_len=old_len,
                new_start=new_start,
                new_len=new_len,
                lines=[],
            )
            file_hunks_map[current_old_path].append(current_hunk)
            continue

        if in_hunk and current_hunk is not None:
            if line.startswith((' ', '+', '-')):
                current_hunk.lines.append(line)
                continue
            else:
                in_hunk = False
                current_hunk = None

    if current_old_path is not None:
        flush_file()

    return file_status_map, file_hunks_map

def build_line_mapping_for_file(
    hunks: List[Hunk],
) -> Dict[int, Optional[int]]:
    mapping: Dict[int, Optional[int]] = {}

    for h in hunks:
        old_line = h.old_start
        new_line = h.new_start

        for raw in h.lines:
            tag = raw[0]
            if tag == ' ':
                mapping[old_line] = new_line
                old_line += 1
                new_line += 1
            elif tag == '-':
                mapping[old_line] = None
                old_line += 1
            elif tag == '+':
                new_line += 1
            else:
                pass

    return mapping

def build_shift_points(hunks: List[Hunk]) -> List[Tuple[int, int]]:
    hunks_sorted = sorted(hunks, key=lambda h: h.old_start)
    shift_points: List[Tuple[int, int]] = []
    cumulative_shift = 0

    for h in hunks_sorted:
        old_end_exclusive = h.old_start + h.old_len
        delta = h.new_len - h.old_len
        cumulative_shift += delta
        shift_points.append((old_end_exclusive, cumulative_shift))

    return shift_points

def apply_shift_for_unmapped_line(
    old_line: int,
    shift_points: List[Tuple[int, int]]
) -> int:
    shift = 0
    for threshold, s in shift_points:
        if old_line >= threshold:
            shift = s
        else:
            break
    return old_line + shift

def _collect_new_line_intervals(
    start_line: int,
    end_line: int,
    line_map: Dict[int, Optional[int]],
    shift_points: List[Tuple[int, int]]
) -> List[Tuple[int, int]]:
    new_lines: List[int] = []

    for old in range(start_line, end_line + 1):
        if old in line_map:
            nl = line_map[old]
            if nl is not None:
                new_lines.append(nl)
        else:
            nl = apply_shift_for_unmapped_line(old, shift_points)
            new_lines.append(nl)

    if not new_lines:
        return []

    new_lines_sorted = sorted(set(new_lines))

    intervals: List[Tuple[int, int]] = []
    cur_start = new_lines_sorted[0]
    cur_end = cur_start

    for ln in new_lines_sorted[1:]:
        if ln == cur_end + 1:
            cur_end = ln
        else:
            intervals.append((cur_start, cur_end))
            cur_start = ln
            cur_end = ln
    intervals.append((cur_start, cur_end))
    return intervals

def transform_zone_with_patch(
    zone: CodeZone,
    file_status_map, file_hunks_map
) -> List["CodeZone"]:

    old_path = zone.file_path

    if old_path not in file_status_map:
        r = zone.copy()
        r.vuln_or_fixed = 'fixed'
        return [r]
    
    status = file_status_map[old_path]

    if status.status == 'deleted' or status.new_path is None:
        return []

    new_path = status.new_path

    hunks = file_hunks_map.get(old_path, [])
    if not hunks:
        new_zone = CodeZone(
            repo=zone.repo,
            vuln_or_fixed='fixed',
            file_path=new_path,
            start_line=zone.start_line,
            end_line=zone.end_line,
            start_column=zone.start_column,
            end_column=zone.end_column,
        )
        return [new_zone]

    line_map = build_line_mapping_for_file(hunks)
    shift_points = build_shift_points(hunks)

    intervals = _collect_new_line_intervals(
        zone.start_line,
        zone.end_line,
        line_map,
        shift_points,
    )

    new_zones: List[CodeZone] = []
    for ns, ne in intervals:
        new_zones.append(
            CodeZone(
                repo=zone.repo,
                vuln_or_fixed='fixed',
                file_path=new_path,
                start_line=ns,
                end_line=ne,
                start_column=zone.start_column,
                end_column=zone.end_column,
            )
        )
    return new_zones

def transform_zones_with_patch(
    zones: List[CodeZone],
    patch_text: str
) -> List[CodeZone]:
    file_status_map, file_hunks_map = parse_unified_diff(patch_text)

    new_zones: List[CodeZone] = []
    for zone in zones:
        transformed = transform_zone_with_patch(
            zone,
            file_status_map,
            file_hunks_map
        )
        new_zones.extend(transformed)

    return new_zones


LINE_RANGE_ROOT = project_dir
LINE_RANGE_COLORS = {
    'changed': 'red',
    'ven': 'blue',
    'patch': 'yellow',
    'extension': 'green',
}


def _merge_function_context_with_base_zones(
    function_zones: List[CodeZone],
    base_zones: List[CodeZone],
    added_zones_out: Optional[List[CodeZone]] = None,
) -> List[CodeZone]:
    context_set = set(function_zones)

    for zone in base_zones:
        if any(zone.overlaps(func_zone) for func_zone in function_zones):
            continue
        context_set.add(zone)
        if added_zones_out is not None:
            added_zones_out.append(zone)

    for zone in context_set:
        zone.code_snippet

    return sorted(context_set)


def _merge_intervals(intervals: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    if not intervals:
        return []
    sorted_intervals = sorted(intervals)
    merged: List[Tuple[int, int]] = [sorted_intervals[0]]
    for start, end in sorted_intervals[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end + 1:
            merged[-1] = (last_start, max(last_end, end))
        else:
            merged.append((start, end))

    return merged


def _subtract_intervals(
    base: List[Tuple[int, int]],
    to_subtract: List[Tuple[int, int]],
) -> List[Tuple[int, int]]:
    if not base:
        return []
    if not to_subtract:
        return base[:]

    base = _merge_intervals(base)
    to_subtract = _merge_intervals(to_subtract)

    result: List[Tuple[int, int]] = []
    j = 0
    for b_start, b_end in base:
        cur_start = b_start
        while j < len(to_subtract) and to_subtract[j][1] < cur_start:
            j += 1

        k = j
        while k < len(to_subtract) and to_subtract[k][0] <= b_end:
            s_start, s_end = to_subtract[k]
            if s_start > cur_start:
                result.append((cur_start, s_start - 1))
            cur_start = max(cur_start, s_end + 1)
            if cur_start > b_end:
                break
            k += 1

        if cur_start <= b_end:
            result.append((cur_start, b_end))

    return result


def _zone_to_root_relative_path(zone: CodeZone, root: str) -> str:
    repo_path = zone.repo.get_path(zone.vuln_or_fixed)
    assert repo_path is not None, f'Repo path is None for {zone.repo} ({zone.vuln_or_fixed})'
    abs_path = os.path.normpath(os.path.join(repo_path, zone.file_path))
    return os.path.relpath(abs_path, root)


def _zones_to_file_intervals(
    zones: List[CodeZone],
    root: str,
) -> Dict[str, List[Tuple[int, int]]]:
    file_intervals: Dict[str, List[Tuple[int, int]]] = defaultdict(list)
    for zone in zones:
        if zone.start_line < 1 or zone.end_line < 1:
            continue
        file_path = _zone_to_root_relative_path(zone, root)
        file_intervals[file_path].append((zone.start_line, zone.end_line))
    return {k: _merge_intervals(v) for k, v in file_intervals.items()}


def _file_intervals_to_zones(file_intervals: Dict[str, List[Tuple[int, int]]]) -> List[dict]:
    zones: List[dict] = []
    for file_path in sorted(file_intervals.keys()):
        for start_line, end_line in file_intervals[file_path]:
            zones.append({
                'file_path': file_path,
                'start_line': start_line,
                'end_line': end_line,
            })
    return zones


def _interval_map_difference(
    left: Dict[str, List[Tuple[int, int]]],
    right: Dict[str, List[Tuple[int, int]]],
) -> Dict[str, List[Tuple[int, int]]]:
    out: Dict[str, List[Tuple[int, int]]] = {}
    for file_path, left_intervals in left.items():
        remained = _subtract_intervals(left_intervals, right.get(file_path, []))
        if remained:
            out[file_path] = remained
    return out


def _check_zone_subset_relation(
    subset_zones: List[CodeZone],
    superset_zones: List[CodeZone],
    root: str,
) -> dict:
    subset_intervals = _zones_to_file_intervals(subset_zones, root=root)
    superset_intervals = _zones_to_file_intervals(superset_zones, root=root)
    subset_minus_superset = _interval_map_difference(subset_intervals, superset_intervals)
    return {
        'is_subset': not subset_minus_superset,
        'subset_minus_superset_zones': _file_intervals_to_zones(subset_minus_superset),
    }


def validate_context_containment_implication(
    task_id: str,
    ven_v: List[CodeZone],
    patch_v: List[CodeZone],
    context_patch_v: List[CodeZone],
    context_fi_v: List[CodeZone],
    ven_f: List[CodeZone],
    patch_f: List[CodeZone],
    context_patch_f: List[CodeZone],
    context_fi_f: List[CodeZone],
    root: str = LINE_RANGE_ROOT,
) -> dict:
    vuln_cond_1 = _check_zone_subset_relation(ven_v, patch_v, root=root)
    vuln_cond_2 = _check_zone_subset_relation(context_patch_v, context_fi_v, root=root)

    fixed_cond_1 = _check_zone_subset_relation(ven_f, patch_f, root=root)
    fixed_cond_2 = _check_zone_subset_relation(context_patch_f, context_fi_f, root=root)

    vuln_implication_holds = (not vuln_cond_1['is_subset']) or vuln_cond_2['is_subset']
    fixed_implication_holds = (not fixed_cond_1['is_subset']) or fixed_cond_2['is_subset']

    return {
        'task_id': task_id,
        'vuln': {
            'ven_in_patch': vuln_cond_1,
            'context_patch_in_context_fi': vuln_cond_2,
            'implication_holds': vuln_implication_holds,
        },
        'fixed': {
            'ven_in_patch': fixed_cond_1,
            'context_patch_in_context_fi': fixed_cond_2,
            'implication_holds': fixed_implication_holds,
        },
        'all_implications_hold': vuln_implication_holds and fixed_implication_holds,
    }


def save_context_containment_implication_report(
    task_id: str,
    payload: dict,
) -> str:
    output_dir = os.path.join(data_dir, 'context', 'consistency')
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, f'{task_id}_implication.json')
    with open(output_path, 'w') as f:
        json.dump(payload, f, indent=2)
    return output_path


def check_patch_fi_context_consistency(
    task_id: str,
    vuln_or_fixed: str,
    root: str = LINE_RANGE_ROOT,
) -> dict:
    assert vuln_or_fixed in {'vuln', 'fixed'}

    patch_path = os.path.join(data_dir, 'context', f'patch_{vuln_or_fixed}', f'{task_id}.json')
    fi_path = os.path.join(data_dir, 'context', f'fi_{vuln_or_fixed}', f'{task_id}.json')

    with open(patch_path, 'r') as f:
        patch_data = json.load(f)
    with open(fi_path, 'r') as f:
        fi_data = json.load(f)

    patch_zones = [CodeZone.from_dict(d) for d in patch_data]
    fi_zones = [CodeZone.from_dict(d) for d in fi_data]

    patch_intervals = _zones_to_file_intervals(patch_zones, root=root)
    fi_intervals = _zones_to_file_intervals(fi_zones, root=root)

    fi_minus_patch = _interval_map_difference(fi_intervals, patch_intervals)
    patch_minus_fi = _interval_map_difference(patch_intervals, fi_intervals)

    strict_equal = (not fi_minus_patch) and (not patch_minus_fi)

    return {
        'task_id': task_id,
        'vuln_or_fixed': vuln_or_fixed,
        'strict_equal': strict_equal,
        'fi_contains_patch': not patch_minus_fi,
        'patch_contains_fi': not fi_minus_patch,
        'fi_minus_patch_zones': _file_intervals_to_zones(fi_minus_patch),
        'patch_minus_fi_zones': _file_intervals_to_zones(patch_minus_fi),
    }


def save_patch_fi_consistency_report(
    task_id: str,
    root: str = LINE_RANGE_ROOT,
) -> str:
    output_dir = os.path.join(data_dir, 'context', 'consistency')
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, f'{task_id}.json')

    payload = {
        'vuln': check_patch_fi_context_consistency(task_id, 'vuln', root=root),
        'fixed': check_patch_fi_context_consistency(task_id, 'fixed', root=root),
    }

    with open(output_path, 'w') as f:
        json.dump(payload, f, indent=2)

    return output_path


def _collect_changed_file_intervals(
    task_id: str,
    vuln_or_fixed: str,
    root: str,
) -> Dict[str, List[Tuple[int, int]]]:
    cve_id, _ = task_id.split('_', 1)
    vi = VulnerabilityInfo.load_data(cve_id)
    file_status_map, file_hunks_map = parse_unified_diff(vi.fix.patch)

    repo_path = vi.frozen_repo.get_path(vuln_or_fixed)
    assert repo_path is not None, f'Repo path is None for {vi.frozen_repo} ({vuln_or_fixed})'

    file_intervals: Dict[str, List[Tuple[int, int]]] = defaultdict(list)

    for old_path, hunks in file_hunks_map.items():
        if len(hunks) == 0:
            continue

        status = file_status_map.get(old_path)

        if vuln_or_fixed == 'vuln':
            if status is not None and status.status == 'new':
                continue
            rel_path = old_path
        else:
            if status is None or status.new_path is None:
                continue
            rel_path = status.new_path

        abs_path = os.path.normpath(os.path.join(repo_path, rel_path))
        out_path = os.path.relpath(abs_path, root)

        changed_lines: List[int] = []
        fallback_lines: List[int] = []

        for h in hunks:
            h_changed: List[int] = []
            old_line = h.old_start
            new_line = h.new_start
            h_fallback_anchor: Optional[int] = None

            for raw in h.lines:
                tag = raw[0]
                if tag == ' ':
                    old_line += 1
                    new_line += 1
                elif tag == '-':
                    if vuln_or_fixed == 'vuln':
                        h_changed.append(old_line)
                    else:
                        if h_fallback_anchor is None:
                            h_fallback_anchor = max(1, new_line)
                    old_line += 1
                elif tag == '+':
                    if vuln_or_fixed == 'fixed':
                        h_changed.append(new_line)
                    else:
                        if h_fallback_anchor is None:
                            h_fallback_anchor = max(1, old_line)
                    new_line += 1

            if h_changed:
                changed_lines.extend(h_changed)
            else:
                if h_fallback_anchor is not None:
                    anchor = h_fallback_anchor
                else:
                    anchor = h.old_start if vuln_or_fixed == 'vuln' else h.new_start
                fallback_lines.append(max(1, anchor))

        for ln in sorted(set(changed_lines) | set(fallback_lines)):
            file_intervals[out_path].append((ln, ln))

    ret = dict()
    for k, v in file_intervals.items():
        merged = _merge_intervals(v)
        ret[k] = merged
    return ret

def build_line_range_sensitivity_from_context(
    task_id: str,
    vuln_or_fixed: str,
    root: str = LINE_RANGE_ROOT,
) -> List[dict]:
    assert vuln_or_fixed in {'vuln', 'fixed'}

    patch_path = os.path.join(data_dir, 'context', f'patch_{vuln_or_fixed}', f'{task_id}.json')
    fi_path = os.path.join(data_dir, 'context', f'fi_{vuln_or_fixed}', f'{task_id}.json')

    with open(patch_path, 'r') as f:
        patch_data = json.load(f)
    with open(fi_path, 'r') as f:
        fi_data = json.load(f)
    step2_path = os.path.join(data_dir, 'step2_results', f'{task_id}.json')
    with open(step2_path, 'r') as f:
        step2_data = json.load(f)

    patch_zones = [CodeZone.from_dict(d) for d in patch_data]
    fi_zones = [CodeZone.from_dict(d) for d in fi_data]
    ven_zones_vuln = [CodeZone.from_dict(d) for d in step2_data]
    if vuln_or_fixed == 'vuln':
        ven_zones = ven_zones_vuln
    else:
        ven_zones = transform_zones_with_patch(ven_zones_vuln, VulnerabilityInfo.load_data(task_id.split('_', 1)[0]).fix.patch)

    changed_intervals = _collect_changed_file_intervals(
        task_id=task_id,
        vuln_or_fixed=vuln_or_fixed,
        root=root,
    )
    ven_intervals = _zones_to_file_intervals(ven_zones, root=root)
    patch_intervals = _zones_to_file_intervals(patch_zones, root=root)
    fi_intervals = _zones_to_file_intervals(fi_zones, root=root)

    extension_intervals: Dict[str, List[Tuple[int, int]]] = {}
    for file_path, intervals in fi_intervals.items():
        remained = _subtract_intervals(intervals, patch_intervals.get(file_path, []))
        if remained:
            extension_intervals[file_path] = remained

    return [
        {
            'name': 'changed',
            'color': LINE_RANGE_COLORS['changed'],
            'zones': _file_intervals_to_zones(changed_intervals),
        },
        {
            'name': 'ven',
            'color': LINE_RANGE_COLORS['ven'],
            'zones': _file_intervals_to_zones(ven_intervals),
        },
        {
            'name': 'patch',
            'color': LINE_RANGE_COLORS['patch'],
            'zones': _file_intervals_to_zones(patch_intervals),
        },
        {
            'name': 'extension',
            'color': LINE_RANGE_COLORS['extension'],
            'zones': _file_intervals_to_zones(extension_intervals),
        },
    ]


def save_line_range_sensitivity(
    task_id: str,
    vuln_or_fixed: str,
    root: str = LINE_RANGE_ROOT,
) -> str:
    output_dir = os.path.join(data_dir, 'context', 'line_ranges')
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, f'{task_id}_{vuln_or_fixed}.json')
    payload = build_line_range_sensitivity_from_context(
        task_id=task_id,
        vuln_or_fixed=vuln_or_fixed,
        root=root,
    )
    with open(output_path, 'w') as f:
        json.dump(payload, f, indent=2)
    return output_path


def save_added_zones_debug_output(
    task_id: str,
    vuln_added_zones: List[CodeZone],
    fixed_added_zones: List[CodeZone],
    root: str = LINE_RANGE_ROOT,
) -> str:
    output_dir = os.path.join(data_dir, 'context', 'no_match_zones')
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, f'{task_id}.json')

    vuln_intervals = _zones_to_file_intervals(vuln_added_zones, root=root)
    fixed_intervals = _zones_to_file_intervals(fixed_added_zones, root=root)

    payload = [
        {
            'name': 'vuln',
            'color': 'blue',
            'zones': _file_intervals_to_zones(vuln_intervals),
        },
        {
            'name': 'fixed',
            'color': 'green',
            'zones': _file_intervals_to_zones(fixed_intervals),
        },
    ]

    with open(output_path, 'w') as f:
        json.dump(payload, f, indent=2)
    return output_path


def _summarize_component_segments(
    selected_segments: List[Tuple[str, object]],
    repo: FrozenRepo,
    vuln_or_fixed: str,
) -> dict:
    deduped = _deduplicate_component_segments(selected_segments, repo, vuln_or_fixed)
    by_kind: Dict[str, int] = defaultdict(int)
    for item in deduped:
        by_kind[item['kind']] += 1

    function_segments = by_kind.get('function', 0)
    total_segments = sum(by_kind.values())
    non_function_segments = total_segments - function_segments

    return {
        'total_segments': total_segments,
        'function_segments': function_segments,
        'non_function_segments': non_function_segments,
        'by_kind': dict(sorted(by_kind.items())),
    }


def _deduplicate_component_segments(
    selected_segments: List[Tuple[str, object]],
    repo: FrozenRepo,
    vuln_or_fixed: str,
) -> List[dict]:
    unique_keys = set()
    raw: List[dict] = []

    for file_path, seg in selected_segments:
        kind = getattr(seg, 'kind', 'unknown')
        start_line = int(getattr(seg, 'start_line', 0) or 0)
        end_line = int(getattr(seg, 'end_line', 0) or 0)
        if start_line <= 0 or end_line <= 0:
            continue
        if end_line < start_line:
            start_line, end_line = end_line, start_line

        key = (
            file_path,
            kind,
            getattr(seg, 'start_byte', None),
            getattr(seg, 'end_byte', None),
            start_line,
            getattr(seg, 'start_column', None),
            end_line,
            getattr(seg, 'end_column', None),
            getattr(seg, 'parent_id', None),
            getattr(seg, 'is_repeated', None),
        )
        if key in unique_keys:
            continue
        unique_keys.add(key)
        raw.append(
            {
                'file_path': file_path,
                'kind': kind,
                'start_line': start_line,
                'end_line': end_line,
            }
        )

    functions = [x for x in raw if x['kind'] == 'function']
    non_functions = [x for x in raw if x['kind'] != 'function']

    merged_non_functions = _merge_adjacent_non_function_components(non_functions)
    filtered_non_functions = _drop_whitespace_only_non_function_components(
        merged_non_functions,
        repo=repo,
        vuln_or_fixed=vuln_or_fixed,
    )

    normalized = functions + filtered_non_functions
    normalized.sort(key=lambda x: (x['file_path'], x['start_line'], x['end_line'], x['kind']))

    return normalized


def _merge_adjacent_non_function_components(components: List[dict]) -> List[dict]:
    by_file: Dict[str, List[dict]] = defaultdict(list)
    for item in components:
        by_file[item['file_path']].append(item)

    merged: List[dict] = []
    for file_path, items in by_file.items():
        items.sort(key=lambda x: (x['start_line'], x['end_line']))
        cur_start: Optional[int] = None
        cur_end: Optional[int] = None

        for item in items:
            s = item['start_line']
            e = item['end_line']
            if cur_start is None:
                cur_start, cur_end = s, e
                continue
            if s <= (cur_end + 1):
                cur_end = max(cur_end, e)
            else:
                merged.append(
                    {
                        'file_path': file_path,
                        'kind': 'non_function',
                        'start_line': cur_start,
                        'end_line': cur_end,
                    }
                )
                cur_start, cur_end = s, e

        if cur_start is not None:
            merged.append(
                {
                    'file_path': file_path,
                    'kind': 'non_function',
                    'start_line': cur_start,
                    'end_line': cur_end,
                }
            )

    return merged


def _drop_whitespace_only_non_function_components(
    components: List[dict],
    repo: FrozenRepo,
    vuln_or_fixed: str,
) -> List[dict]:
    repo_path = repo.get_path(vuln_or_fixed)
    assert repo_path is not None, f'Repo path is None for {repo} ({vuln_or_fixed})'

    file_cache: Dict[str, List[str]] = {}
    kept: List[dict] = []

    for item in components:
        file_path = item['file_path']
        abs_path = os.path.normpath(os.path.join(repo_path, file_path))

        if file_path not in file_cache:
            try:
                file_cache[file_path] = read_lines_with_auto_encoding(abs_path)
            except Exception as e:
                logger.warning(f'[component_filter] Failed to read {abs_path}: {e}')
                kept.append(item)
                continue

        lines = file_cache[file_path]
        start = max(1, int(item['start_line']))
        end = max(start, int(item['end_line']))

        if len(lines) == 0:
            text = ''
        else:
            start_idx = min(start - 1, len(lines))
            end_idx = min(end, len(lines))
            text = ''.join(lines[start_idx:end_idx])

        if text.strip(' \t\r\n') == '':
            continue

        kept.append(item)

    return kept


def save_context_component_counts(task_id: str, payload: dict) -> str:
    output_dir = os.path.join(data_dir, 'context', 'component_counts')
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, f'{task_id}.json')
    with open(output_path, 'w') as f:
        json.dump(payload, f, indent=2)
    return output_path


def _segment_to_root_relative_path(
    repo: FrozenRepo,
    vuln_or_fixed: str,
    file_path: str,
    root: str,
) -> str:
    repo_path = repo.get_path(vuln_or_fixed)
    assert repo_path is not None, f'Repo path is None for {repo} ({vuln_or_fixed})'
    abs_path = os.path.normpath(os.path.join(repo_path, file_path))
    return os.path.relpath(abs_path, root)


def _component_segments_to_zones(
    selected_segments: List[Tuple[str, object]],
    repo: FrozenRepo,
    vuln_or_fixed: str,
    root: str,
    *,
    function_only: bool,
) -> List[dict]:
    zones: List[dict] = []
    deduped = _deduplicate_component_segments(selected_segments, repo, vuln_or_fixed)

    for item in deduped:
        file_path = item['file_path']
        kind = item['kind']
        is_function = (kind == 'function')
        if function_only != is_function:
            continue

        out_path = _segment_to_root_relative_path(
            repo=repo,
            vuln_or_fixed=vuln_or_fixed,
            file_path=file_path,
            root=root,
        )
        zones.append(
            {
                'file_path': out_path,
                'start_line': item['start_line'],
                'end_line': item['end_line'],
            }
        )

    zones.sort(key=lambda z: (z['file_path'], z['start_line'], z['end_line']))
    return zones


def save_component_line_ranges(
    task_id: str,
    vuln_or_fixed: str,
    repo: FrozenRepo,
    patch_segments: List[Tuple[str, object]],
    fi_segments: List[Tuple[str, object]],
    root: str = LINE_RANGE_ROOT,
) -> str:
    output_dir = os.path.join(data_dir, 'context', 'line_ranges')
    os.makedirs(output_dir, exist_ok=True)
    output_path = os.path.join(output_dir, f'{task_id}_{vuln_or_fixed}_components.json')

    patch_function = _component_segments_to_zones(
        selected_segments=patch_segments,
        repo=repo,
        vuln_or_fixed=vuln_or_fixed,
        root=root,
        function_only=True,
    )
    patch_non_function = _component_segments_to_zones(
        selected_segments=patch_segments,
        repo=repo,
        vuln_or_fixed=vuln_or_fixed,
        root=root,
        function_only=False,
    )
    fi_function = _component_segments_to_zones(
        selected_segments=fi_segments,
        repo=repo,
        vuln_or_fixed=vuln_or_fixed,
        root=root,
        function_only=True,
    )
    fi_non_function = _component_segments_to_zones(
        selected_segments=fi_segments,
        repo=repo,
        vuln_or_fixed=vuln_or_fixed,
        root=root,
        function_only=False,
    )

    payload = [
        {
            'name': 'patch_function',
            'color': '#1f77b4',
            'zones': patch_function,
        },
        {
            'name': 'patch_non_function',
            'color': '#17becf',
            'zones': patch_non_function,
        },
        {
            'name': 'fi_function',
            'color': '#2ca02c',
            'zones': fi_function,
        },
        {
            'name': 'fi_non_function',
            'color': '#98df8a',
            'zones': fi_non_function,
        },
    ]

    with open(output_path, 'w') as f:
        json.dump(payload, f, indent=2)

    return output_path




def get_patch_zones(vi: VulnerabilityInfo) -> Tuple[List[CodeZone], List[CodeZone]]:
    margin_lines = 3
    
    file_status_map, file_hunks_map = parse_unified_diff(vi.fix.patch)
    # print(file_hunks_map)
    repo = vi.frozen_repo

    vuln_zones: List[CodeZone] = []
    fixed_zones: List[CodeZone] = []

    
    def in_range(x, min_x, max_x):
        return min(max_x, max(min_x, x))
    
    def shrink_line_no(start: int, end: int, total: int, margin: int):
        if total <= 0:
            return 1, 1
        if start > 1:
            start += margin
        if end < total:
            end -= margin
        start = in_range(start, 1, total)
        end = in_range(end, 1, total)
        if end < start:
            end = start
        return start, end

    def hunk_range(start: int, length: int, total: int, margin: int) -> Tuple[int, int]:
        # Pure add/del hunks may have zero length on one side; anchor to one line.
        end = start + length - 1 if length > 0 else start
        return shrink_line_no(start, end, total=total, margin=margin)

    for old_path, hunks in file_hunks_map.items():
        if len(hunks) == 0:  # Binary file change
            continue
        status = file_status_map[old_path]
        if status.status == 'new':
            continue
        total = repo.get_line_count(old_path, 'vuln')
        for h in hunks:
            vs, ve = hunk_range(h.old_start, h.old_len, total=total, margin=margin_lines)
            vuln_zones.append(CodeZone(
                repo=repo,
                vuln_or_fixed='vuln',
                file_path=old_path,
                start_line=vs,
                end_line=ve,
                start_column=1,
                end_column=1,
            ))

    for old_path, hunks in file_hunks_map.items():
        if len(hunks) == 0:  # Binary file change
            continue
        status = file_status_map[old_path]
        if status.status == 'deleted' or status.new_path is None:
            continue
        new_path = status.new_path
        total = repo.get_line_count(new_path, 'fixed')
        for h in hunks:
            fs, fe = hunk_range(h.new_start, h.new_len, total=total, margin=margin_lines)
            fixed_zones.append(CodeZone(
                repo=repo,
                vuln_or_fixed='fixed',
                file_path=new_path,
                start_line=fs,
                end_line=fe,
                start_column=1,
                end_column=1,
            ))

    return vuln_zones, fixed_zones

joern_id_base = 12

def code_zones_to_component_zones(
    cz_list: list[CodeZone],
    joern_id: int,
    repo: FrozenRepo,
    vuln_or_fixed: str,
) -> list[CodeZone]:
    component_zone_set = set()
    for cz in cz_list:
        assert str(repo) == str(cz.repo), f'Repo mismatch: {repo} vs {cz.repo}'
        component_zone_set |= find_overlapping_components(
            cz,
            vuln_or_fixed,
        )
    
    # Merge all the overlapping zones
    merged_zones = merge_overlapping_zones(component_zone_set)
    
    for component in merged_zones:
        component.code_snippet  # Get code snippet to fill it
    return merged_zones

def extract_context(tid: int, task_id: str):
    os.makedirs(os.path.join(data_dir, 'context', 'fi_vuln'), exist_ok=True)
    os.makedirs(os.path.join(data_dir, 'context', 'fi_fixed'), exist_ok=True)
    os.makedirs(os.path.join(data_dir, 'context', 'patch_vuln'), exist_ok=True)
    os.makedirs(os.path.join(data_dir, 'context', 'patch_fixed'), exist_ok=True)
    os.makedirs(os.path.join(data_dir, 'context', 'line_ranges'), exist_ok=True)
    
    # Load vulnbility info
    cve_id, it = task_id.split('_')
    vi = VulnerabilityInfo.load_data(cve_id)
    if vi.frozen_repo.size > 2e5:  # 200 MB
        raise Exception(f'Repo size too large: {vi.frozen_repo} ({vi.frozen_repo.size} bytes)')
    
    # Load and check
    step2_path = os.path.join(data_dir, 'step2_results', f'{task_id}.json')
    with open(step2_path, 'r') as f:
        cz_list = json.load(f)
    for cz_dict in cz_list:
        if cz_dict is None:
            raise Exception(f'Incomplete context for {task_id}')
    
    # Prepare patch zones
    patch_v, patch_f = get_patch_zones(vi)

    # Get and save patch context
    context_patch_v = code_zones_to_component_zones(
        patch_v,
        joern_id_base + tid,
        vi.frozen_repo,
        vuln_or_fixed='vuln',
    )
    context_patch_f = code_zones_to_component_zones(
        patch_f,
        joern_id_base + tid,
        vi.frozen_repo,
        vuln_or_fixed='fixed',
    )
    with open(os.path.join(data_dir, 'context', 'patch_vuln', f'{task_id}.json'), 'w') as f:
        json.dump([func.to_dict() for func in context_patch_v], f, indent=2)
    with open(os.path.join(data_dir, 'context', 'patch_fixed', f'{task_id}.json'), 'w') as f:
        json.dump([func.to_dict() for func in context_patch_f], f, indent=2)
    
    # Get context
    ven_v = [CodeZone.from_dict(cz) for cz in cz_list]
    added_vuln_zones: List[CodeZone] = []
    added_fixed_zones: List[CodeZone] = []

    # func(ven.v) + func(patch.v) + ven.v
    context_fi_f = code_zones_to_component_zones(
        ven_v + patch_v,
        joern_id_base + tid,
        vi.frozen_repo,
        vuln_or_fixed='vuln',
    )
    
    # ven.v -> ven.f
    ven_f = transform_zones_with_patch(ven_v, vi.fix.patch)
    # func(ven.f) + func(patch.f) + ven.f
    context_fi_v = code_zones_to_component_zones(
        ven_f + patch_f,
        joern_id_base + tid,
        vi.frozen_repo,
        vuln_or_fixed='fixed',
    )
    
    # Save context
    with open(os.path.join(data_dir, 'context', 'fi_vuln', f'{task_id}.json'), 'w') as f:
        json.dump([func.to_dict() for func in context_fi_f], f, indent=2)
    with open(os.path.join(data_dir, 'context', 'fi_fixed', f'{task_id}.json'), 'w') as f:
        json.dump([func.to_dict() for func in context_fi_v], f, indent=2)

    # Save extra zones injected during merge for debugging.
    save_added_zones_debug_output(
        task_id=task_id,
        vuln_added_zones=added_vuln_zones,
        fixed_added_zones=added_fixed_zones,
    )

    # Generate line-level ranges for visualization.
    save_line_range_sensitivity(task_id, 'vuln')
    save_line_range_sensitivity(task_id, 'fixed')

    # Save strict consistency report between patch and fi contexts.
    save_patch_fi_consistency_report(task_id)

    implication_report = validate_context_containment_implication(
        task_id=task_id,
        ven_v=ven_v,
        patch_v=patch_v,
        context_patch_v=context_patch_v,
        context_fi_v=context_fi_f,
        ven_f=ven_f,
        patch_f=patch_f,
        context_patch_f=context_patch_f,
        context_fi_f=context_fi_v,
        root=LINE_RANGE_ROOT,
    )
    save_context_containment_implication_report(task_id, implication_report)

    if not implication_report['all_implications_hold']:
        raise AssertionError(
            f"Containment implication failed for {task_id}: "
            f"vuln={implication_report['vuln']['implication_holds']}, "
            f"fixed={implication_report['fixed']['implication_holds']}"
        )

class GetContext(Process):
    OPERATION_NAME = 'get_context'
    RESULT_NAME = 'context'
    FORMER_PROCESS = Step2
    JOERN_ID_BASE = joern_id_base

    def _run(self, task_id: str) -> None:
        extract_context(self.tid, task_id)
    
    @classmethod
    def _validate_result(cls, task_id: str) -> bool:
        context_ready = all(
            os.path.isfile(os.path.join(data_dir, 'context', subdir, f'{task_id}.json'))
            for subdir in ['fi_vuln', 'fi_fixed', 'patch_vuln', 'patch_fixed']
        )
        line_ranges_ready = all(
            os.path.isfile(os.path.join(data_dir, 'context', 'line_ranges', f'{task_id}_{vuln_or_fixed}.json'))
            for vuln_or_fixed in ['vuln', 'fixed']
        )
        consistency_ready = os.path.isfile(
            os.path.join(data_dir, 'context', 'consistency', f'{task_id}.json')
        )
        implication_ready = os.path.isfile(
            os.path.join(data_dir, 'context', 'consistency', f'{task_id}_implication.json')
        )
        return (
            context_ready
            and line_ranges_ready
            and consistency_ready
            and implication_ready
        )

    def _finalize(self, task_id: str) -> None:
        joern_id = self.JOERN_ID_BASE + self.tid
        Joern.kill(joern_id)
