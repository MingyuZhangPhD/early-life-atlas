#!/usr/bin/env python3
"""Verify the exact 527-paper Atlas static ZIP and assemble a new output, offline.

This standalone file needs only the pinned ZIP. Every archive/manifest/member
byte is verified in memory before output creation. ZIP/core/path/safe-write
logic is reused unchanged from the validated v32 transfer assembler.
"""
from __future__ import annotations

import argparse
from datetime import date
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
from urllib.parse import urlsplit
import zipfile



SOURCE_COMMIT = "e3aad59508f4383cf855fcac8eb41c3e0371b65a"


BASE_PATH = "/early-life-atlas/"


COUNTS = {"analysisRows": 2704, "primaryPapers": 527, "reviews": 77}


MAX_ZIP_BYTES = 8 * 1024 * 1024


MAX_TOTAL_BYTES = 32 * 1024 * 1024


MAX_ENTRY_BYTES = 8 * 1024 * 1024


MAX_ENTRIES = 600


MAX_MANIFEST_BYTES = 256 * 1024


SHA = re.compile(r"[a-f0-9]{64}\Z")


STUDY_PATH = re.compile(r"study/(?:[1-9][0-9]{0,9}|r-[a-z0-9][a-z0-9-]{3,75})/index\.html\Z")


STATIC_PATHS = frozenset({
    "assets/ui/model.js", "assets/ui/view.js", "assets/ui/outcomes.js",
    "assets/ui/exposure-topics.js", "assets/ui/access-location.js",
    "assets/ui/filter-groups.js", "assets/ui/methods-content.js",
    "style.css", "search.js", "assets/render.js", "assets/boot.js",
    "assets/app.js", "assets/noscript.css", "data.json", "taxonomy.json",
    "public-data-allowlist.json", ".nojekyll", "index.html", "404.html",
    "reviews/index.html", "methods/index.html", "about/index.html",
    "contact/index.html", "suggest/index.html", "search-strategy/index.html",
    "search-strategy/as-run/index.html", "search-strategy/as-run.json",
    "search-strategy/as-run.txt", "search-strategy/history.json",
    "search-strategy/index.json", "search-strategy/2026-12-03.json", "search-strategy/2026-12-04.json", "search-strategy/2026-12-07.json", "search-strategy/2026-12-11.json",
})


MANIFEST_NAME = "export-manifest.json"


ARCHIVE_BYTES = 2213104
ARCHIVE_SHA256 = "f300c2e42a19e1dbafaf492465a4da36f4262a717f13ad9b8995526565b2d2d7"
PINNED_MANIFEST = {"exportManifest": {"bytes": 91454, "path": "export-manifest.json", "sha256": "828048f7dfede178d8702bb7f636aaccf38a8de71dd0b32688733336db182aba"}}


class AssemblyError(ValueError):
    """The release cannot be safely or completely verified."""


def _require(condition, message):
    if not condition:
        raise AssemblyError(message)


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _keys(value, expected, label):
    _require(isinstance(value, dict) and set(value) == set(expected), label + " has unexpected or missing fields")


def _size(value, maximum, label, minimum=0):
    _require(type(value) is int and minimum <= value <= maximum, label + " is outside the allowed size range")


def _digest(value, label):
    _require(isinstance(value, str) and SHA.fullmatch(value) is not None, label + " is not a canonical SHA-256")


def _json(raw, label):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            _require(key not in result, label + " contains duplicate JSON keys")
            result[key] = value
        return result
    def constant(value):
        raise AssemblyError(label + " contains a non-JSON constant")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=constant)
    except AssemblyError:
        raise
    except (UnicodeError, ValueError, TypeError, RecursionError, OverflowError) as error:
        raise AssemblyError(label + " is malformed JSON") from error


def _absolute(value, label):
    raw = os.fspath(value)
    _require(isinstance(raw, str) and raw and "\x00" not in raw, label + " is not a usable local path")
    _require(".." not in Path(raw).parts, label + " cannot contain parent traversal")
    return Path(os.path.abspath(raw))


def _guard_chain(path):
    """Reject every existing symlink/non-directory parent, including ancestors."""
    parts = [*reversed(path.parents), path]
    for item in parts:
        _require(not item.is_symlink(), "Symlink components are not allowed")
        if item != path and item.exists():
            _require(item.is_dir(), "A path parent is not a directory")


def _read_regular(path, maximum, label):
    _guard_chain(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        _require(stat.S_ISREG(path.lstat().st_mode), label + " is not a regular file")
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            _require(stat.S_ISREG(info.st_mode), label + " is not a regular file")
            _require(info.st_size <= maximum, label + " exceeds its byte cap")
            raw = stream.read(maximum + 1)
    except AssemblyError:
        raise
    except OSError as error:
        raise AssemblyError(label + " could not be read safely") from error
    _require(len(raw) <= maximum, label + " exceeds its byte cap")
    return raw


def _identity(value, label):
    _require(type(value.get("schemaVersion")) is int and value["schemaVersion"] == 1, label + " schemaVersion mismatch")
    _require(value.get("sourceCommit") == SOURCE_COMMIT, label + " source commit mismatch")
    _require(value.get("basePath") == BASE_PATH, label + " basePath mismatch")
    _keys(value.get("counts"), COUNTS, label + " counts")
    _require(all(type(value["counts"][key]) is int and value["counts"][key] == expected for key, expected in COUNTS.items()), label + " counts mismatch")


def _allowed_path(value):
    return isinstance(value, str) and (value in STATIC_PATHS or STUDY_PATH.fullmatch(value) is not None)


def _manifest(raw, release):
    pin = release["exportManifest"]
    _require(len(raw) == pin["bytes"] and _sha(raw) == pin["sha256"], "Export manifest byte/hash mismatch")
    manifest = _json(raw, "export-manifest.json")
    _keys(manifest, {"schemaVersion", "sourceCommit", "sourcePublicURL", "basePath", "counts", "snapshotDates", "limitations", "fileAllowlist"}, "Export manifest")
    _identity(manifest, "Export manifest")
    source = manifest["sourcePublicURL"]
    _require(isinstance(source, str) and len(source) <= 4096, "Invalid public source URL")
    try:
        parsed = urlsplit(source)
        host = parsed.hostname or ""
        _require(parsed.scheme == "https" and "." in host and not parsed.username and not parsed.password and not parsed.query and not parsed.fragment and not re.search(r"\s", source), "Invalid public source URL")
        _require(not re.fullmatch(r"[0-9.]+", host) and ":" not in host and not re.search(r"(?:^|\.)(?:localhost|local|internal|test|invalid|onion)$", host, re.I), "Nonpublic source URL")
        parsed.port
    except (ValueError, TypeError) as error:
        raise AssemblyError("Invalid public source URL") from error
    dates = manifest["snapshotDates"]
    _keys(dates, {"lastUpdate", "lastLiteratureSearchDate", "lastSearchCoverage"}, "Snapshot dates")
    for key in ("lastUpdate", "lastLiteratureSearchDate"):
        value = dates[key]
        _require(isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value) is not None, "Invalid recorded snapshot date")
        try:
            date.fromisoformat(value)
        except ValueError as error:
            raise AssemblyError("Invalid recorded snapshot date") from error
    _require(isinstance(dates["lastSearchCoverage"], str) and len(dates["lastSearchCoverage"]) <= 16000, "Invalid snapshot coverage text")
    limitations = manifest["limitations"]
    _require(isinstance(limitations, list) and len(limitations) <= 32 and all(isinstance(value, str) and len(value) <= 16000 for value in limitations), "Invalid limitations")
    files = manifest["fileAllowlist"]
    _require(isinstance(files, list) and 1 <= len(files) < MAX_ENTRIES, "Invalid manifest file count")
    pins = {}
    total = len(raw)
    for entry in files:
        _keys(entry, {"path", "bytes", "sha256"}, "Manifest file")
        name = entry["path"]
        _require(_allowed_path(name), "Unexpected or noncanonical static path")
        _require(name not in pins, "Duplicate manifest file path")
        _size(entry["bytes"], MAX_ENTRY_BYTES, "Static file bytes")
        _digest(entry["sha256"], "Static file digest")
        pins[name] = entry
        total += entry["bytes"]
    _require(total <= MAX_TOTAL_BYTES, "Manifest uncompressed byte cap exceeded")
    return manifest, pins


def _zip_files(data, release):
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            _require(1 <= len(infos) <= MAX_ENTRIES, "ZIP entry count cap exceeded")
            by_name = {}
            total = 0
            for info in infos:
                name = info.filename
                _require(info.orig_filename == name and isinstance(name, str) and "\\" not in name and not name.startswith("/") and "\x00" not in name, "Unsafe ZIP member name")
                _require(name == MANIFEST_NAME or _allowed_path(name), "Unexpected or noncanonical ZIP path")
                _require(name not in by_name, "Duplicate ZIP member")
                mode = (info.external_attr >> 16) & 0xFFFF
                _require(not info.is_dir() and not info.external_attr & (0x10 | 0x400) and stat.S_IFMT(mode) in (0, stat.S_IFREG), "ZIP directories, links and special files are forbidden")
                _require(not info.flag_bits & (0x1 | 0x40), "Encrypted ZIP members are forbidden")
                _require(info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED), "Unsupported ZIP compression")
                _size(info.file_size, MAX_ENTRY_BYTES, "ZIP member bytes")
                _size(info.compress_size, MAX_ZIP_BYTES, "Compressed member bytes")
                total += info.file_size
                _require(total <= MAX_TOTAL_BYTES, "ZIP uncompressed byte cap exceeded")
                by_name[name] = info
            _require(MANIFEST_NAME in by_name, "Export manifest is missing from ZIP")
            _require(by_name[MANIFEST_NAME].file_size == release["exportManifest"]["bytes"], "Manifest declared size mismatch")
            with archive.open(by_name[MANIFEST_NAME]) as stream:
                raw_manifest = stream.read(MAX_MANIFEST_BYTES + 1)
            manifest, pins = _manifest(raw_manifest, release)
            _require(set(by_name) == set(pins) | {MANIFEST_NAME}, "ZIP member set differs from the pinned manifest")
            verified = {MANIFEST_NAME: raw_manifest}
            for name, pin in pins.items():
                info = by_name[name]
                _require(info.file_size == pin["bytes"], "Static file declared size mismatch")
                with archive.open(info) as stream:
                    raw = stream.read(MAX_ENTRY_BYTES + 1)
                _require(len(raw) == pin["bytes"] and _sha(raw) == pin["sha256"], "Static file byte/hash mismatch")
                verified[name] = raw
            return verified, manifest
    except AssemblyError:
        raise
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, NotImplementedError, EOFError) as error:
        raise AssemblyError("ZIP verification failed") from error


def _write_verified(files, output):
    _guard_chain(output)
    _require(not output.exists(), "Output already exists; nothing overwritten")
    output.parent.mkdir(parents=True, exist_ok=True)
    _guard_chain(output)
    output.mkdir(mode=0o755, exist_ok=False)
    try:
        for name, raw in files.items():
            target = output / name
            _guard_chain(target)
            target.parent.mkdir(parents=True, exist_ok=True)
            _guard_chain(target)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(target, flags, 0o644)
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
    except BaseException:
        # Output was created exclusively by this run. Never leave a partial site.
        if output.is_dir() and not output.is_symlink():
            shutil.rmtree(output)
        raise


def verify_archive(archive, output):
    """Verify the pinned local ZIP completely, then create fresh static output."""
    archive = _absolute(archive, "Archive")
    output = _absolute(output, "Output")
    _guard_chain(archive)
    _guard_chain(output)
    _require(not output.exists(), "Output already exists; nothing overwritten")
    data = _read_regular(archive, MAX_ZIP_BYTES, "Archive")
    _require(len(data) == ARCHIVE_BYTES and _sha(data) == ARCHIVE_SHA256, "Archive byte/hash mismatch")
    _require(data.startswith(b"PK\x03\x04"), "ZIP must begin with a file header")
    files, manifest = _zip_files(data, PINNED_MANIFEST)
    # All payload validation has completed. No output writes occurred above.
    _write_verified(files, output)
    return {"files": len(files), "bytes": sum(len(raw) for raw in files.values()),
            "sourceCommit": SOURCE_COMMIT, "basePath": BASE_PATH, "counts": dict(COUNTS),
            "zipSHA256": ARCHIVE_SHA256,
            "exportManifestSHA256": PINNED_MANIFEST["exportManifest"]["sha256"]}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Verify and assemble the exact offline 527-paper Atlas ZIP")
    parser.add_argument("--archive", required=True, help="The exact early-life-atlas-pages-527-dec11.zip file")
    parser.add_argument("--output", required=True, help="New output directory; must not exist")
    args = parser.parse_args(argv)
    try:
        summary = verify_archive(args.archive, args.output)
    except (AssemblyError, OSError, zipfile.BadZipFile) as error:
        print("Verification refused: " + str(error), file=sys.stderr)
        return 2
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
