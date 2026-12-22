#!/usr/bin/env python3
"""Derives the word lists of the passphrase strength check from their pinned sources (Story 4.4).

    python3 -I derive.py <directory of the downloaded sources> <output directory>

The sources are the files SOURCES names, downloaded by hand from the URLs README.md records; one
whose SHA-256 differs is refused. They are read as text, never executed. The output is one entry
per line, the most frequent first, so that a line's number is the entry's rank. Entries are folded
as crates/vilicus-core/src/strength/fold.rs folds a candidate (a test there holds every entry to
that fold). Standard library only; no network.
"""

import collections
import hashlib
import re
import sys
import unicodedata
from pathlib import Path

SOURCES = {
    "fr-sentence-collector.txt": "214f3d5b0110e86e3f2018ca6971b918db8ad5cc4c5612ebab58cd0849fb0715",
    "en-sentence-collector.txt": "31ac8e200449ebd7aee4a8c6bd16d4dafd076cf11f7c3efe1035f0283712d136",
    "zxcvbn-passwords.txt": "6313cc5ef683a0461416318ee3b16f3d771a3cd10ea2aae54571d27ff95d951f",
}
WORDS = 20_000
PASSWORDS = 10_000
MAX_LEN = 24
LIGATURES = str.maketrans({"œ": "oe", "æ": "ae", "ß": "ss"})
WORD = re.compile(r"[a-z]+")
PRINTABLE = re.compile(r"[!-~]{4,24}")


def fold(text: str) -> str:
    decomposed = unicodedata.normalize("NFD", text)
    return "".join(c for c in decomposed if not unicodedata.combining(c)).lower().translate(LIGATURES)


def words(text: str) -> list[str]:
    counts = collections.Counter(word for word in WORD.findall(fold(text)) if len(word) <= MAX_LEN)
    ranked = sorted(counts.items(), key=lambda entry: (-entry[1], entry[0]))
    return [word for word, _ in ranked[:WORDS]]


def passwords(text: str) -> list[str]:
    ranked = (fold(line.split()[0]) for line in text.splitlines() if line.strip())
    return list(dict.fromkeys(entry for entry in ranked if PRINTABLE.fullmatch(entry)))[:PASSWORDS]


def main() -> None:
    sources, output = Path(sys.argv[1]), Path(sys.argv[2])
    texts = {}
    for name, expected in SOURCES.items():
        content = (sources / name).read_bytes()
        found = hashlib.sha256(content).hexdigest()
        if found != expected:
            sys.exit(f"{name} has SHA-256 {found}, expected {expected}")
        texts[name] = content.decode("utf-8")
    lists = {
        "fr.txt": words(texts["fr-sentence-collector.txt"]),
        "en.txt": words(texts["en-sentence-collector.txt"]),
        "passwords.txt": passwords(texts["zxcvbn-passwords.txt"]),
    }
    for name, entries in lists.items():
        (output / name).write_bytes(("\n".join(entries) + "\n").encode("ascii"))


if __name__ == "__main__":
    main()
