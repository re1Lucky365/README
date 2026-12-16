Yes everything 
999 billion years backup since and restore and blocking all AI models from tampering and destroying anything
Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        2.Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation the rights",
            "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell",
            "copies of the Software, subject to the following conditions above and in LICENSE.",
        ]
    if license_type == "Apache-2.0":
        return [
            f"Copyright {year} {holder}",
            "SPDX-License-Identifier: Apache-2.0",
            'Licensed under the Apache License, Version 2.0 (the "License");',
            "you may not use this file except in compliance with the License.",
            "You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0",
        ]
    return [
        f"Copyright (c) {year} {holder}. All Rights Reserved.",
        "SPDX-License-Identifier: LicenseRef-Proprietary-Commercial",
        "PROPRIETARY AND CONFIDENTIAL. Unauthorized copying or distribution is prohibited.",
    ]


def format_header_for_language(language: str, header_lines: list[str]) -> str:
    if language in ("python", "shell"):
        commented = "\n".join(f"# {line}" if line else "#" for line in header_lines)
        return f"{commented}\n\n"
    if language == "go":
        commented = "\n".join(f"// {line}" if line else "//" for line in header_lines)
        return f"{commented}\n\n"
    if language == "c_style":
        body = "\n".join(f" * {line}" if line else " *" for line in header_lines)
        return f"/**\n{body}\n */\n\n"
    raise ValueError(f"Unsupported language family: {language}")


def is_already_licensed(content: str, scan_prefix_chars: int = 2000) -> bool:
    return bool(ALREADY_LICENSED_RE.search(content[:scan_prefix_chars]))


def find_insertion_offset(content: str, language: str) -> int:
    """Compute character offset after shebangs or Go build tags so directives remain valid."""
    pos = 0
    if content.startswith("\ufeff"):
        pos = 1

    rest = content[pos:]
    if language in ("python", "shell"):
        m_shebang = SHEBANG_RE.match(rest)
        if m_shebang:
            pos += m_shebang.end()
            rest = content[pos:]
        if language == "shell":
            m_sc = SHELLCHECK_RE.match(rest)
            if m_sc:
                pos += m_sc.end()
    elif language == "go":
        m_build = GO_BUILD_TAG_RE.match(rest)
        if m_build:
            pos += m_build.end()

    return pos


def prepend_header_to_text(content: str, language: str, header_block: str) -> str:
    idx = find_insertion_offset(content, language)
    prefix = content[:idx]
    suffix = content[idx:].lstrip("\r\n")
    if prefix and not prefix.endswith("\n"):
        prefix += "\n"
    if suffix:
        return f"{prefix}{header_block}{suffix}\n"
    return f"{prefix}{header_block.rstrip()}\n"


def iter_target_files(root: Path, exclude_dirs: set[str]) -> list[tuple[Path, str]]:
    targets: list[tuple[Path, str]] = []
    if root.is_file():
        lang = EXTENSION_TO_LANGUAGE.get(root.suffix.lower())
        return [(root, lang)] if lang else []

    for dirpath, dirnames, filenames in os_walk_sorted(root, exclude_dirs):
        _ = dirpath
        dirnames[:] = [d for d in dirnames if d not in exclude_dirs and not (Path(dirpath) / d).is_symlink()]
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            lang = EXTENSION_TO_LANGUAGE.get(fpath.suffix.lower())
            if lang:
                targets.append((fpath, lang))
    return targets


def os_walk_sorted(root: Path, exclude_dirs: set[str]):
    import os

    for current_root, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        yield current_root, dirs, files


def process_directory(
    root: Path,
    license_type: str,
    year: int,
    holder: str,
    exclude_dirs: set[str],
    dry_run: bool = False,
    check_only: bool = False,
) -> tuple[int, int]:
    header_lines = build_header_lines(license_type=license_type, year=year, holder=holder)
    updated_count = 0
    skipped_count = 0

    for fpath, language in iter_target_files(root, exclude_dirs):
        raw_content = fpath.read_text(encoding="utf-8")
        if is_already_licensed(raw_content):
            skipped_count += 1
            print(f"[SKIP] Already licensed: {fpath}")
            continue

        header_block = format_header_for_language(language, header_lines)
        new_content = prepend_header_to_text(raw_content, language, header_block)
        updated_count += 1

        if dry_run or check_only:
            mode_label = "CHECK" if check_only else "DRY-RUN"
            print(f"[{mode_label}] Missing header: {fpath}")
        3.1Restrict everything full lockdown 
args.check#!/usr/bin/env python3
"""Prepend matching license and copyright headers to source files and skip licensed ones."""
services:
  verify-manifest:
    image: python:3.12-slim
    container_name: adpbetty-verify-manifest
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    cpus: "0.5"
    mem_limit: 256m
    memswap_limit: 256m
    working_dir: /data/inbox
    volumes:
      - ./inbox:/data/inbox:ro
    command: ["sha256sum", "--check", "--strict", "/data/inbox/MANIFEST.sha256"]

  pipeline-ingest:
    image: python:3.12-slim
    container_name: adpbetty-pipeline-ingest
    depends_on:
      verify-manifest:
        condition: service_completed_successfully
    network_mode: "none"
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    cpus: "2.0"
    mem_limit: 1g
    memswap_limit: 1g
    tmpfs:
      - /tmp:rw,noexec,nosuid,nodev,size=256m
    volumes:
      - ./inbox:/data/inbox:ro
      - ./pipeline:/app/pipeline:ro
      - ./out:/data/out:rw
    command:
      - python3
      - /app/pipeline/ingest_dedup.py
      - --input-dir
      - /data/inbox
      - --out-dir
      - /data/out
# 1. Stage sample input and generate inbox MANIFEST.sha256
mkdir -p inbox out
printf '{"source":"node-1","event":"sync","ts":1734139200}\n' > inbox/batch_001.jsonl
(cd inbox && sha256sum batch_001.jsonl > MANIFEST.sha256)
sudo chown 65534:65534 out && chmod 0750 out

# 2. Run manifest verification followed by offline ingestion
docker compose up --abort-on-container-exit

# 3. Verify output checksums and confirm containers exited cleanly
(cd out && sha256sum -c MANIFEST.sha256)
docker compose ps -a
printf '{"source":"node-1","event":"tampered","ts":1734139201}\n' >> inbox/batch_001.jsonl
docker compose up --abort-on-container-exit


from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

DEFAULT_EXCLUDE_DIRS: set[str] = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    "vendor",
}

EXTENSION_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".go": "go",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ts": "c_style",
    ".tsx": "c_style",
    ".js": "c_style",
    ".jsx": "c_style",
    ".mjs": "c_style",
    ".cjs": "c_style",
}

ALREADY_LICENSED_RE = re.compile(
    r"(copyright\s+\(?c\)?|spdx-license-identifier|mit license|apache license|"
    r"all rights reserved|proprietary and confidential|permission is hereby granted)",
    re.IGNORECASE,
)

SHEBANG_RE = re.compile(r"^#!.*\n")
SHELLCHECK_RE = re.compile(r"^(?:#\s*shellcheck\s+.*\n)+")
GO_BUILD_TAG_RE = re.compile(r"^(?:(?://go:build\s+.*|//\s*\+build\s+.*)\n)+")


def build_header_lines(license_type: str, year: int, holder: str) -> list[str]:
    if license_type == "MIT":
        return [
            f"Copyright (c) {year} {holder}",
            "SPDX-License-Identifier: MIT",
            "Permission is hereby granted, free of charge, to any person obtaining a copy",
            'of this software and associated documentation files (the "Software"), to deal',
            "in the Software without restriction, including without limitation 

![Profile views](https://gpvc.arturio.dev/BEPb) ![GitHub top language](https://img.shields.io/github/languages/top/BEPb/README) ![GitHub language count](https://img.shields.io/github/languages/count/BEPb/README)
![GitHub code size in bytes](https://img.shields.io/github/languages/code-size/BEPb/README)
![GitHub repo size](https://img.shields.io/github/repo-size/BEPb/README) ![GitHub](https://img.shields.io/github/license/BEPb/README) ![GitHub last commit](https://img.shields.io/github/last-commit/BEPb/README)

![GitHub User's stars](https://img.shields.io/github/stars/BEPb?style=social)
<p align="left">
<img src="https://visitor-badge.laobi.icu/badge?page_id=BEPb.README" alt="visitors"/>
</p>

Read in other languages: [Russian](README.ru.md), [हिन्दी](README.hindi.md), [中國人](README.chinese.md)

# All about README.md file markup


## Where did the term "README" come from? (Etymology)

Important information that the user should read before continuing, project descriptions on GitHub in the language
markdown markup is placed in the file "README.md"

The term dates back to at least the 1970s, the time when informational paper notes were placed on stacks.
punched cards "READ ME!" scribbled on them describing their use. Possibly titled README
could be a playful nudge to Lewis Carroll's Alice's Adventures in Wonderland, which has a potion and cake with
labeled "DRINK ME" and "EAT ME" respectively.

The README pattern displayed in capital letters is a consistent aspect throughout history.
In addition to the visual expressiveness of using capital letters, UNIX systems sort capital letters before
in lowercase letters, conveniently placing README before the rest of the contents of the directory.



## Table of contents

1. [Horizontal-line](#Horizontal-line)
2. [Title](#Title)
3. [Text](#Text)
   * 3.1. plain text
   * 3.2. One line of text
   * 3.3. Multiline text
   * 3.4. Text selection
   * 3.5. Line wrapping
   * 3.6. Italics
   * 3.7. Fatty
   * 3.8. Strikethrough
4. [Insert tables](#Insert-tables)
5. [Lists](#Lists)
    * 5.1. Marked
    * 5.2. Numbered
6. [Links](#Links)
    * 6.1. Text hyperlink
    * 6.2. Image link
7. [Useful links](#Useful-links)
    * 7.1. Shields
    * 7.2. Emoji
8. [Hidden menu](#Hidden-menu)

    
## Horizontal line

A horizontal line (separating line) can be obtained in three ways:
* *** (using three consecutive '*' (asterisk))、
***
* --- (using three consecutive '-' (dash))、
---
* ___ (using three consecutive '_' characters (underscore))
___

they all display the horizontal line effect
____

[Back to Table of Contents](#Table-of-Contents)
____
## Title

The heading (font) size can be 6 levels, it depends on the number of `#` (pound) characters at the beginning of the line.


```
# First level heading
## Heading of the second level
### Third level heading
#### Fourth level heading
##### Level 5 heading
###### Level 6 heading
```

# First level heading
## Heading of the second level
### Third level heading
#### Fourth level heading
##### Level 5 heading
###### Level 6 heading

Heading 1 (another way)
=
A first level heading can also be created with one or more '=' characters placed on
line following the title:

```
Heading 1
=
```

Heading 2 (another way)
-
A second level heading can also be created with one or more '-' characters placed on
line following the title:

```
Heading 2
-
```

[Back to Table of Contents](#Table-of-Contents)
____

## Text
### 3.1. plain text
Here the usual text is displayed, without any manipulations.


[Back to Table of Contents](#Table-of-Contents)
____
### 3.2. One line of text
    text on one line

Add 4 spaces at the beginning of the line and your text will be highlighted in a separate window, as in the example. Sometimes it works on
tab, but not always.... the tab character is sometimes indented by 3 or more spaces.


[Back to Table of Contents](#Table-of-Contents)
____
### 3.3. Multiline text
    HERE LIES A BIG STUDENT;
    HIS FATE IS NEGOTIABLE.
    CARRY AWAY MEDICINE:
    THE ILLNESS OF LOVE IS INCURED!

Add 4 spaces at the beginning of each line and your text will be highlighted in a separate window, as in the example.

[Back to Table of Contents](#Table-of-Contents)
____
### 3.4. Text selection
The above examples will not be able to keep the indentation of complex text on each line, for this purpose use in
three backticks "```", and they must be on separate lines before and after the text, respectively.

```
"Strive not for success, but for the values that it gives."
                                          Albert Einstein
```
If you only use a pair of backticks, then your text will be highlighted, but not indented. Same way
you can highlight individual words in the text.

``
Life is what happens to you while you are making plans.
                                                      John Lennon
``

``Logic`` can take you from point A to point B, and ``imagination`` can take you anywhere. (Albert Einstein)

But that's not all, often we feel the need to place code fragments, it is desirable not only to keep indents,
but also highlight with color, for this you need to specify the programming language after the first three quotes
```python
from django.contrib import admin
# admin settings
# Register your models here.

from .models import Phonenumber, Division, MilitaryUnit


class PhonenumberAdmin(admin.ModelAdmin): # describe the Directory section of the admin panel
    # specify the displayed fields
    list_display = (
        'id',
        'military_unit', # specify the military unit from the MilitaryUnit table
        'division', # specify the division from the Division table
        'subdivision',
    )
```
____

[Back to Table of Contents](#Table-of-Contents)
____
### 3.5. Line wrapping
Perhaps this is not usual and not familiar, but when you press the "Enter" button, your text will still be displayed in one
line, and in order for your transfer to work, you need to add two spaces at the end of the line

Or just add an empty string, i.e. press "Enter" 2 times. In this case, the transfer effect will be achieved, but
line spacing will be larger.

[Back to Table of Contents](#Table-of-Contents)
____
### 3.6. Italics
Place text between two characters '*' (asterisks) or '_' (underscores) and it will turn into
*italic text* or _italic text_
```
*italic text* or _italic text_
```
[Back to Table of Contents](#Table-of-Contents)
____
### 3.7. Fatty
Place text between two double '*' (asterisks) or '_' (underscore) characters and it will turn into
__bold text__ or **bold text**
```
__bold text__ or **bold text**
```
Text between three characters '*' (asterisks) or '_' (underscores) turns it into bold italic text:
___Bold Italic___ or ***Bold Italic***
```
___Bold Italic___ or ***Bold Italic***
```

[Back to Table of Contents](#Table-of-Contents)
____
### 3.8. Strikethrough
Place text between two double '~' characters and it will turn into
~~Strikethrough TEXT~~
```
~~Strikethrough TEXT~~
```

[Back to Table of Contents](#Table-of-Contents)
____
## Insert tables

simple table
```
|Author|Andrey Marinchenko|
|---|---|
|Profession| python-developer|
|Article| About markup in the README|
```
|Author|Andrey Marinchenko|
|---|---|
|Profession| python-developer|
|Article| About markup in the README|

[Back to Table of Contents](#Table-of-Contents)
____

## Lists
### 5.1. Marked
A bulleted list is formed by the characters -, + or * that begin each new line of the list
- first
- second
- the third
### 5.2. Numbered
The numbered list is created like regular line numbering,
1. first
1.1. first subparagraph
1.2. second subparagraph
1.3. third subparagraph
2. second
3. third
4. fourth

[Back to Table of Contents](#Table-of-Contents)
____
## Links
## 6.1. Text hyperlink
## Link to external URL
We can just add a link from the browser https://github.com/BEPb and it will work, but if we want to hide it
after the text, the link must be placed in parentheses, and the text in square brackets immediately before the link
```
Click here ---> [tyts](https://github.com/BEPb)
```
Click here ---> [tyts](https://github.com/BEPb)
    
## Link to text inside README.md
If we form a link inside the README.md file, then we should remember that we can only refer to headers,
[See "Heading" section](#Heading)
```
[See "Heading" section](#Heading)
```
But what if the title consists of several words?... You need to replace all spaces with '-' as a section about
[Horizontal line](#Horizontal-line)
```
[Horizontal line](#Horizontal-line)
```
## 6.2. Image link
Everything works exactly the same combination of exclamation point + square brackets + parentheses
```
![Doesn't matter](https://avatars.githubusercontent.com/u/57312267?v=4 "caption image on hover")
```
![Doesn't matter](https://avatars.githubusercontent.com/u/57312267?v=4 "caption image on hover")

If you have previously created a folder with images that you wish to use in your README file, then for
displaying such images, you must specify the relative address of your file in the repository, for example, in my
the media folder contains an image called super.jfif, to display you need to enter
```
![](./media/super.jfif)
```
![](./media/super.jfif)

[Back to Table of Contents](#Table-of-Contents)
____
### Useful links

https://shields.io/ - If you want to add shields, for example those at the beginning of this file, then
go to the site, select a shield, usually type in the name on the gihab, the name of the repository and copy the code of the shield into
your readme file.

https://github.com/BEPb/README/blob/master/emogi.md - If you want to decorate your readmi file with emoji
:smiling_imp: , :innocent: then just copy the code from the table opposite the one you need.

### Hidden menu
</b></details>

<details>
<summary>What do I need to do to get collapsible text?</summary><br><b>

Copy the given code and paste your blocks and symbols
```
</b></details>
<details>
<summary> The name of your hidden text </summary><br><b>

Here is your hidden text
</b></details>

```
 

</b></details>