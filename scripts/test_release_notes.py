#!/usr/bin/env python3
"""Fixture tests for scripts/release_notes.py.

Run with `python3 scripts/test_release_notes.py`; exits 0 only when every case
passes. No framework, no network.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO / "scripts" / "release_notes.py"


def _load():
  spec = importlib.util.spec_from_file_location("release_notes", SCRIPT_PATH)
  if spec is None or spec.loader is None:
    raise RuntimeError(f"cannot load {SCRIPT_PATH}")
  module = importlib.util.module_from_spec(spec)
  spec.loader.exec_module(module)
  return module


RN = _load()
ORIGINAL_CHANGELOG = RN.CHANGELOG_PATH
ORIGINAL_IMAGE_REPOSITORY = os.environ.get("IMAGE_REPOSITORY")
os.environ["IMAGE_REPOSITORY"] = "ghcr.io/syavne/d-oauth-server"

SAMPLE = """# Changelog

## [Unreleased]

### Added

- next thing

## [1.2.3-rc1] - 2026-01-02

### Fixed

- prerelease fix

## [1.2.3] - 2026-01-01

### Added

- final feature

## [1.2] - 2025-12-01

- minor shadow
"""


def _expect_error(label, fn):
  try:
    fn()
  except RN.ReleaseNotesError:
    return
  raise AssertionError(f"{label}: expected ReleaseNotesError")


def _run_main(argv):
  out, err = io.StringIO(), io.StringIO()
  with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
    code = RN.main(argv)
  return code, out.getvalue(), err.getvalue()


def test_semver_section_and_digest():
  notes = RN.render_notes("v1.2.3", "sha256:abcd", SAMPLE)
  assert "### Added" in notes
  assert "- final feature" in notes
  assert "- minor shadow" not in notes, "section must stop at the next ## heading"
  assert "prerelease fix" not in notes, "another version must not bleed in"
  assert "ghcr.io/syavne/d-oauth-server@sha256:abcd" in notes
  assert "signed with cosign" in notes
  assert notes.rstrip().endswith("attached to the image.")


def test_image_repository_comes_from_environment():
  previous = os.environ.get("IMAGE_REPOSITORY")
  os.environ["IMAGE_REPOSITORY"] = "ghcr.io/example/d-oauth-server"
  try:
    notes = RN.render_notes("v1.2.3", "sha256:abcd", SAMPLE)
    assert "ghcr.io/example/d-oauth-server@sha256:abcd" in notes
    assert "ghcr.io/syavne/d-oauth-server" not in notes
  finally:
    if previous is None:
      os.environ.pop("IMAGE_REPOSITORY", None)
    else:
      os.environ["IMAGE_REPOSITORY"] = previous


def test_missing_image_repository_fails_closed():
  previous = os.environ.pop("IMAGE_REPOSITORY", None)
  try:
    _expect_error(
      "missing image repository",
      lambda: RN.render_notes("v1.2.3", "sha256:abcd", SAMPLE),
    )
  finally:
    if previous is not None:
      os.environ["IMAGE_REPOSITORY"] = previous


def test_tag_without_v():
  notes = RN.render_notes("1.2.3", "sha256:abcd", SAMPLE)
  assert "- final feature" in notes
  assert "- prerelease fix" not in notes


def test_hyphenated_prerelease_section():
  notes = RN.render_notes("v1.2.3-rc1", "sha256:abcd", SAMPLE)
  assert "- prerelease fix" in notes
  assert "- final feature" not in notes


def test_short_version_is_exact_not_prefix():
  notes = RN.render_notes("v1.2", "sha256:abcd", SAMPLE)
  assert "- minor shadow" in notes
  assert "- final feature" not in notes


def test_missing_section_fails_closed():
  _expect_error("missing", lambda: RN.render_notes("v9.9.9", "sha256:abcd", SAMPLE))


def test_prefix_version_does_not_match():
  _expect_error("prefix", lambda: RN.render_notes("v1", "sha256:abcd", SAMPLE))


def test_empty_section_fails_closed():
  empty = "## [2.0.0] - 2026-02-01\n\n## [1.0.0] - 2026-01-01\n\n- old\n"
  _expect_error("empty", lambda: RN.render_notes("v2.0.0", "sha256:abcd", empty))


def test_reference_definitions_are_excluded():
  changelog = """## [2.0.0] - 2026-02-01

### Added

- new feature

[Unreleased]: https://example.invalid/unreleased
[2.0.0]: https://example.invalid/2.0.0
"""
  notes = RN.render_notes("v2.0.0", "sha256:abcd", changelog)
  assert "- new feature" in notes
  assert "[Unreleased]:" not in notes
  assert "[2.0.0]:" not in notes


def test_fenced_heading_does_not_end_section():
  changelog = """## [2.0.0] - 2026-02-01

### Added

- before

```text
## not a version
- code example
```

- after

## [1.0.0] - 2026-01-01

- old
"""
  notes = RN.render_notes("v2.0.0", "sha256:abcd", changelog)
  assert "- before" in notes
  assert "- after" in notes
  assert "## not a version" in notes
  assert "- old" not in notes


def test_section_without_bullets_fails_closed():
  heading_only = "## [2.0.0] - 2026-02-01\n\n### Added\n\n## [1.0.0] - 2026-01-01\n\n- old\n"
  reference_only = "## [2.0.0] - 2026-02-01\n\n[Unreleased]: https://example.invalid\n"
  _expect_error(
    "heading only",
    lambda: RN.render_notes("v2.0.0", "sha256:abcd", heading_only),
  )
  _expect_error(
    "reference only",
    lambda: RN.render_notes("v2.0.0", "sha256:abcd", reference_only),
  )


def test_duplicate_section_fails_closed():
  dup = SAMPLE + "\n## [1.2.3] - 2026-03-01\n\n- duplicate\n"
  _expect_error("duplicate", lambda: RN.render_notes("v1.2.3", "sha256:abcd", dup))


def test_unreleased_tag_rejected():
  _expect_error(
    "unreleased", lambda: RN.render_notes("vUnreleased", "sha256:abcd", SAMPLE)
  )


def test_invalid_digest_rejected():
  _expect_error("empty", lambda: RN.render_notes("v1.2.3", "", SAMPLE))
  _expect_error("space", lambda: RN.render_notes("v1.2.3", "sha256:ab cd", SAMPLE))


def test_cli_success_and_failure_exit_codes():
  try:
    RN.CHANGELOG_PATH = ORIGINAL_CHANGELOG
    code, out, err = _run_main(["release_notes.py", "v0.1.0", "sha256:deadbeef"])
    assert code == 0, err
    assert "Client ID metadata documents" in out
    assert "ghcr.io/syavne/d-oauth-server@sha256:deadbeef" in out
    code, out, err = _run_main(["release_notes.py", "v9.9.9", "sha256:deadbeef"])
    assert code == 1
    assert out == "", "a failed render must not write a release body"
    assert "no section" in err
    code, out, err = _run_main(["release_notes.py"])
    assert code == 2
    assert out == ""
  finally:
    RN.CHANGELOG_PATH = ORIGINAL_CHANGELOG


def test_cli_missing_changelog_fails_closed():
  try:
    with tempfile.TemporaryDirectory() as tmp:
      RN.CHANGELOG_PATH = Path(tmp) / "CHANGELOG.md"
      code, out, err = _run_main(["release_notes.py", "v0.1.0", "sha256:deadbeef"])
      assert code == 1
      assert out == ""
      assert "release_notes.py:" in err
  finally:
    RN.CHANGELOG_PATH = ORIGINAL_CHANGELOG


def test_real_changelog_has_0_1_0_section():
  notes = RN.render_notes(
    "v0.1.0", "sha256:deadbeef", ORIGINAL_CHANGELOG.read_text(encoding="utf-8")
  )
  assert "### Added" in notes
  assert "RFC 8707 resource indicators" in notes
  assert "[Unreleased]:" not in notes
  assert "[0.1.0]:" not in notes


def main() -> int:
  tests = [value for name, value in sorted(globals().items()) if name.startswith("test_")]
  try:
    for test in tests:
      test()
  except AssertionError as error:
    print(f"FAIL {error}", file=sys.stderr)
    return 1
  finally:
    if ORIGINAL_IMAGE_REPOSITORY is None:
      os.environ.pop("IMAGE_REPOSITORY", None)
    else:
      os.environ["IMAGE_REPOSITORY"] = ORIGINAL_IMAGE_REPOSITORY
  print(f"release-notes tests: {len(tests)} passed")
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
