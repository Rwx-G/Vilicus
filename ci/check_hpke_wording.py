#!/usr/bin/env python3
"""Fails on any sentence of the repository that says HPKE, or a crate that implements it, was
audited (Story 4.6 AC4; NFR-7, D61): the crate rests on an internal review, an exception to D28,
and is never called audited.

Every text file outside SKIPPED_DIRECTORIES is read. Comment markers are stripped and the lines of
a paragraph joined, so a claim split over two comment lines is still one sentence. In a sentence
that names HPKE, each claim of CLAIM fails unless a word of NEGATION comes before it in the same
clause ("is not audited", "never call the crate audited", "no audited implementation exists"). A
sentence that names audited libraries in general and HPKE as their exception passes: "audited
libraries, with one recorded exception: HPKE". A sentence that starts with a word of BACKWARD, as
"It" or "The crate", is read with the subject of the sentence before it, so "HPKE comes from the
`hpke` crate. It was audited." fails.

The check reads wording, not meaning: a claim with none of the words of CLAIM ("the audit found
nothing"), or one that refers to HPKE from further away, passes, and is left to the review.

Usage: check_hpke_wording.py [root]
Standard library only. Exits 1 and prints every sentence at fault.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Iterator
from itertools import pairwise
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
# Third-party sources, build output and what git ignores or keeps for itself.
SKIPPED_DIRECTORIES = {".git", ".claude", "vendor", "target", "node_modules", "_bmad", "_bmad-output", "__pycache__"}
# This check and its tests quote the claims it refuses.
SKIPPED_FILES = {"ci/check_hpke_wording.py", "ci/test_check_hpke_wording.py"}

SUBJECT = re.compile(r"hpke", re.IGNORECASE)
CLAIM = re.compile(
    r"\baudited\b|\b(?:passed|had|has|received|underwent|undergone|after|with)\s+(?:an?|its|the|several)\s+(?:[\w-]+\s+){0,3}audits?\b",
    re.IGNORECASE,
)
NEGATION = re.compile(r"\b(?:not|never|no|nor|none|neither|nothing|without|cannot|isn't|wasn't|hasn't)\b", re.IGNORECASE)
BACKWARD = re.compile(r"[\"'(*_`]*(?:it|(?:the|this|that|its)\s+(?:crate|library|implementation|package|version))\b", re.IGNORECASE)
GENERAL_CLAIM = re.compile(r"\baudited(?:[ -]cryptographic)?[ -](?:libraries|crates)\b", re.IGNORECASE)
EXCEPTION = re.compile(r"\bexceptions?\b", re.IGNORECASE)
CLAUSE_BREAK = re.compile(r"[,;:()|]|\b(?:but|and|because|since)\b", re.IGNORECASE)
# "`a`, `b` and `c`" is one list, not three clauses.
LIST_SEPARATOR = re.compile(r"(?<=`)(?:,| and)\s+(?=`)")
COMMENT_MARKER = re.compile(r"^\s*(?://[/!]?|#+!?|\*(?=\s)|--|>|<!--)?\s*")
# A table row, a list item or a bold lead-in starts a sentence of its own.
NEW_PARAGRAPH = re.compile(r"\||[-*+] |\d+\. |\*\*")
SENTENCE_END = re.compile(r"(?<=[.!?])[\"')*_`]*\s+")


def paragraphs(text: str) -> Iterator[tuple[int, str]]:
    """The first line number and the joined text of each run of lines that a blank line, or one
    NEW_PARAGRAPH matches, ends."""
    start, lines = 0, []
    for number, line in enumerate(text.splitlines(), 1):
        content = COMMENT_MARKER.sub("", line, count=1).strip()
        if lines and NEW_PARAGRAPH.match(content):
            yield start, " ".join(lines)
            start, lines = 0, []
        if content:
            start = start or number
            lines.append(content)
        elif lines:
            yield start, " ".join(lines)
            start, lines = 0, []
    if lines:
        yield start, " ".join(lines)


def is_at_fault(sentence: str, previous: str = "") -> bool:
    if not SUBJECT.search(sentence) and not (SUBJECT.search(previous) and BACKWARD.match(sentence)):
        return False
    sentence = LIST_SEPARATOR.sub(" ", sentence)
    for claim in CLAIM.finditer(sentence):
        clause = CLAUSE_BREAK.split(sentence[: claim.start()])[-1]
        general = GENERAL_CLAIM.match(sentence, claim.start()) and EXCEPTION.search(sentence)
        if not NEGATION.search(clause) and not general:
            return True
    return False


def check_text(where: str, text: str) -> list[str]:
    return [
        f"wording: {where}, paragraph at line {line}: HPKE is called audited: {sentence}"
        for line, paragraph in paragraphs(text)
        for previous, sentence in pairwise(["", *SENTENCE_END.split(paragraph)])
        if is_at_fault(sentence, previous)
    ]


def check(root: Path) -> tuple[list[str], int]:
    """The violations under `root`, and how many files name HPKE."""
    violations, naming = [], 0
    for directory, directories, files in os.walk(root):
        directories[:] = sorted(set(directories) - SKIPPED_DIRECTORIES)
        for name in sorted(files):
            path = Path(directory, name)
            where = path.relative_to(root).as_posix()
            if where in SKIPPED_FILES or not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if SUBJECT.search(text):
                naming += 1
                violations.extend(check_text(where, text))
    return violations, naming


def main() -> int:
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else REPO_ROOT
    violations, naming = check(root)
    for violation in violations:
        print(violation)
    if not naming:
        print(f"wording: no file under {root} names HPKE, so nothing was checked")
    if violations or not naming:
        return 1
    print(f"HPKE wording check passed: {naming} files name HPKE")
    return 0


if __name__ == "__main__":
    sys.exit(main())
