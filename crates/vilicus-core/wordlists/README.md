---
title: 'Word lists of the passphrase strength check'
author: Rwx-G
---

# Word lists of the passphrase strength check

`vilicus_core::strength` embeds the three lists of this directory (Story 4.4, AC4; FR-110). Each holds one entry per line, the most frequent first, folded to lower case without accents or ligatures, so that a line's number is the entry's rank. They hold about 415 KB together, embedded as they are.

| File | What it is | Source | Licence |
|---|---|---|---|
| `fr.txt` | the most frequent words of the French sentences | Common Voice, `server/data/fr/sentence-collector.txt` | CC0-1.0, `LICENSE-CC0.txt` |
| `en.txt` | the most frequent words of the English sentences | Common Voice, `server/data/en/sentence-collector.txt` | CC0-1.0, `LICENSE-CC0.txt` |
| `passwords.txt` | the most common passwords | zxcvbn, `data/passwords.txt` | MIT, `LICENSE-ZXCVBN.txt` |

## Sources

Read on 2026-12-22. The sources are not copied here; their hashes are pinned in `derive.py`.

- Common Voice, <https://github.com/common-voice/common-voice>, commit `2dc538396eb26b6d36160e7db1f09ce0c77332b7`. The repository is under MPL-2.0, but its sentence texts are not: `server/data/LICENSE` and `server/data/en/LICENSE` are the CC0 1.0 text copied here as `LICENSE-CC0.txt`, and the repository's README states that the sentences of `/server/data` are released under CC0. Only the sentences people submitted through the Sentence Collector are used, none of the files extracted from Wikipedia or Europarl.
  - <https://raw.githubusercontent.com/common-voice/common-voice/2dc538396eb26b6d36160e7db1f09ce0c77332b7/server/data/fr/sentence-collector.txt>, saved as `fr-sentence-collector.txt`, SHA-256 `214f3d5b0110e86e3f2018ca6971b918db8ad5cc4c5612ebab58cd0849fb0715`.
  - <https://raw.githubusercontent.com/common-voice/common-voice/2dc538396eb26b6d36160e7db1f09ce0c77332b7/server/data/en/sentence-collector.txt>, saved as `en-sentence-collector.txt`, SHA-256 `31ac8e200449ebd7aee4a8c6bd16d4dafd076cf11f7c3efe1035f0283712d136`.
- zxcvbn, <https://github.com/dropbox/zxcvbn>, commit `67c4ece9efc40c9d0a1d7d995b2b22a91be500c2`. Its password list counts Mark Burnett's published corpus of ten million passwords, which its README credits. Only this data file is used, no code.
  - <https://raw.githubusercontent.com/dropbox/zxcvbn/67c4ece9efc40c9d0a1d7d995b2b22a91be500c2/data/passwords.txt>, saved as `zxcvbn-passwords.txt`, SHA-256 `6313cc5ef683a0461416318ee3b16f3d771a3cd10ea2aae54571d27ff95d951f`.

The MIT licence asks for its notice in copies: a package that ships the binary ships `LICENSE-ZXCVBN.txt`'s text with its third-party notices.

## Hashes

`SHA256SUMS` holds these, and a test of `vilicus-core` (`the_word_lists_are_the_recorded_ones`) fails when a file differs from it, when another file sits in this directory, or when this document lacks one of the hashes.

- `en.txt`: `ee38b89e35605f8eda47dab65d344d0d244d3af7e4966116233012d30793e46b`
- `fr.txt`: `e1372c3ea14fae358d08377adca847c8fd861b33e0e1aa6181fbaef91163d3bf`
- `passwords.txt`: `2762a62fae51d0e4d1bd56359d51c602d45767e779bb2582a7f4570c645f9ea0`
- `LICENSE-CC0.txt`: `bf474cdfd02e162603358e4e3615182018cad27593d2bf5e75ca13e4a5a6af0c`
- `LICENSE-ZXCVBN.txt`: `8fd6c9ffe44291acd207a4d3cf7d6db5ac05f585ee1cf45db9fc6b153b08990f`

## Deriving them again

Download the three sources under the names above into a new directory, then from this directory:

```sh
python3 -I derive.py <directory of the sources> .
sha256sum --check SHA256SUMS
```

The words are counted, not reviewed: the lists hold inflected forms, proper nouns and vulgar words, which is what an attacker tries. They are never shown to anyone.
