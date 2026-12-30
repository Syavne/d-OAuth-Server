#!/usr/bin/env python3
"""Render GitHub release notes for a tag from docs/CHANGELOG.md.

Usage: python3 scripts/release_notes.py <tag> <digest>

The image repository is read from IMAGE_REPOSITORY; the supply-chain workflow
maps its REGISTRY_IMAGE value to that variable.

The release body is the exact `## [<version>]` CHANGELOG section (a leading
`v` on the tag is stripped), excluding Markdown reference definitions, followed
by the signed image digest line. A missing, duplicated, or bullet-less section
fails closed: the script exits non-zero and writes nothing to stdout, so the
release job cannot publish a wrong body.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
CHANGELOG_PATH = REPO_ROOT / "docs" / "CHANGELOG.md"
_REFERENCE_DEFINITION = re.compile(r"^[ ]{0,3}\[[^\]]+\]:[ \t]*\S+")
_BULLET = re.compile(r"^[ ]{0,3}(?:[-+*]|\d+[.)])[ \t]+")


class ReleaseNotesError(Exception):
  """The CHANGELOG cannot produce release notes for the requested tag."""


def changelog_version(tag: str) -> str:
  version = tag.strip()
  if version.startswith("v"):
    version = version[1:]
  if (
    not version
    or version == "Unreleased"
    or any(ch in version for ch in " \t\r\n[]")
  ):
    raise ReleaseNotesError(f"invalid release tag: {tag!r}")
  return version


def _fence_marker(line: str) -> tuple[str, int, str] | None:
  stripped = line.lstrip(" ")
  if len(line) - len(stripped) > 3 or not stripped.startswith(("```", "~~~")):
    return None
  marker = stripped[0]
  length = 0
  while length < len(stripped) and stripped[length] == marker:
    length += 1
  if length < 3:
    return None
  return marker, length, stripped[length:]


def _markdown_lines(lines: list[str]) -> list[tuple[int, str, bool]]:
  marked: list[tuple[int, str, bool]] = []
  fence: tuple[str, int] | None = None
  for index, line in enumerate(lines):
    marker = _fence_marker(line)
    outside = fence is None
    marked.append((index, line, outside))
    if fence is None:
      if marker is not None:
        fence = (marker[0], marker[1])
    elif marker is not None:
      char, length, rest = marker
      if char == fence[0] and length >= fence[1] and not rest.strip():
        fence = None
  return marked


def extract_section(changelog: str, version: str) -> str:
  heading = f"## [{version}]"
  lines = changelog.splitlines()
  marked_lines = _markdown_lines(lines)
  matches = [
    index
    for index, line, outside in marked_lines
    if outside and (line == heading or line.startswith(heading + " "))
  ]
  if not matches:
    raise ReleaseNotesError(f"docs/CHANGELOG.md has no section {heading!r}")
  if len(matches) > 1:
    raise ReleaseNotesError(
      f"docs/CHANGELOG.md has duplicate sections {heading!r}"
    )
  body: list[str] = []
  has_bullet = False
  for _, line, outside in marked_lines[matches[0] + 1 :]:
    if outside and line.startswith("## "):
      break
    if outside and _REFERENCE_DEFINITION.match(line):
      continue
    body.append(line)
    if outside and _BULLET.match(line):
      has_bullet = True
  if not has_bullet:
    raise ReleaseNotesError(
      f"docs/CHANGELOG.md section {heading!r} is empty (no bullets)"
    )
  return "\n".join(body).strip()


def render_notes(tag: str, digest: str, changelog: str) -> str:
  version = changelog_version(tag)
  digest = digest.strip()
  if not digest or any(ch.isspace() for ch in digest):
    raise ReleaseNotesError(f"invalid image digest: {digest!r}")
  image_repository = os.environ.get("IMAGE_REPOSITORY", "").strip()
  if not image_repository or any(ch.isspace() for ch in image_repository):
    raise ReleaseNotesError(f"invalid image repository: {image_repository!r}")
  section = extract_section(changelog, version)
  image_line = (
    f"Container image `{image_repository}@{digest}` "
    "(linux/amd64 + linux/arm64), signed with cosign; the SBOM and "
    "provenance attestations are attached to the image."
  )
  return f"{section}\n\n{image_line}\n"


def main(argv: list[str]) -> int:
  if len(argv) != 3:
    print("usage: release_notes.py <tag> <digest>", file=sys.stderr)
    return 2
  tag, digest = argv[1], argv[2]
  try:
    changelog = CHANGELOG_PATH.read_text(encoding="utf-8")
    notes = render_notes(tag, digest, changelog)
  except (OSError, ReleaseNotesError) as error:
    print(f"release_notes.py: {error}", file=sys.stderr)
    return 1
  sys.stdout.write(notes)
  return 0


if __name__ == "__main__":
  raise SystemExit(main(sys.argv))
