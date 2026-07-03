from __future__ import annotations

import os
from typing import Iterable


# Extension -> candidate languages. Overlap means potential ambiguity.
EXTENSION_LANGUAGE_CANDIDATES: dict[str, set[str]] = {
    ".java": {"Java"},
    ".c": {"C"},
    ".h": {"C", "C++"},
    ".cc": {"C++"},
    ".cpp": {"C++"},
    ".cxx": {"C++"},
    ".hpp": {"C++"},
    ".hh": {"C++"},
    ".hxx": {"C++"},
}


def infer_language_from_file_paths(file_paths: Iterable[str]) -> str:
    """
    Infer a single language from file extensions.

    Rules:
    - If all file extensions are compatible with exactly one language, return that language.
    - If extensions imply multiple languages, or include unknown/no extension, return "unknown".
    """
    candidate_languages: set[str] | None = None
    has_any_path = False

    for file_path in file_paths:
        has_any_path = True
        ext = os.path.splitext(file_path)[1].lower()
        langs = EXTENSION_LANGUAGE_CANDIDATES.get(ext)
        if langs is None:
            return "unknown"
        if candidate_languages is None:
            candidate_languages = set(langs)
        else:
            candidate_languages &= langs
        if not candidate_languages:
            return "unknown"

    if not has_any_path or candidate_languages is None or len(candidate_languages) != 1:
        return "unknown"
    return next(iter(candidate_languages))
