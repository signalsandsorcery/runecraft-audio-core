#!/usr/bin/env python3
"""Finds platform-specific code outside the files that own it, and what is new since a given commit. It scans Rust tokens without expanding macros."""
import argparse
from collections import Counter, defaultdict
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import os
import posixpath
import re
import stat
import subprocess
import tomllib

BOUNDARIES = {"runecraft-ipc", "runecraft-log", "runecraft-rt"}
# The existing native API comparison is test infrastructure, with no production exemption.
API_SNAPSHOT_TEST = "crates/runecraft-contracts/tests/public_api.rs"
API_SNAPSHOT_GUARD = 'cfg ! ( all ( target_os = "macos" , target_arch = "aarch64" ) )'
TARGETS = {"macos", "linux", "windows", "apple-other", "unix-other", "other"}
UNIX = TARGETS - {"windows", "other"}
TOKEN = re.compile(
    r'(?P<skip>\s+|//[^\n]*)|(?P<comment>/\*)|(?P<raw>(?:br|cr|r)(?P<hash>\#*)")'
    r'|(?:b|c)?"(?:\\.|[^"\\])*"|b?\'(?:\\(?:x..|u\{[^}]*\}|.)|[^\'\n\\])\''
    r'|[A-Za-z_][A-Za-z_0-9]*|::|.', re.S
)
COMMENT = re.compile(r"/\*|\*/")
MODULE = re.compile(r"(?:pub (?:\( [^)]* \) )?)?mod (\w+) ;")
IMPORT = re.compile(r"(?:pub (?:\( [^)]* \) )?)?use (\w+) (?:as |:: )")
PATH = re.compile(r'path = "([\w./-]+)"')


def tokens(source):
    words, lines = [], []
    offset, line = 0, 1
    while offset < len(source):
        match = TOKEN.match(source, offset)
        end = match.end()
        if match["comment"]:
            depth = 1
            while depth:
                marker = COMMENT.search(source, end)
                if marker is None:
                    raise ValueError("unclosed block comment")
                end = marker.end()
                depth += 1 if marker[0] == "/*" else -1
        elif match["raw"]:
            marker = '"' + match["hash"]
            stop = source.find(marker, end)
            if stop < 0:
                raise ValueError("unclosed raw string")
            end = stop + len(marker)
        if not (match["skip"] or match["comment"]):
            words.append(source[offset:end])
            lines.append(line)
        line += source.count("\n", offset, end)
        offset = end
    return words, lines


def end_of(words, start, closing):
    opening = words[start]
    depth = 0
    for i in range(start, len(words)):
        depth += (words[i] == opening) - (words[i] == closing)
        if not depth:
            return i
    raise ValueError(f"unclosed {opening} at token {start}")


def parts(words):
    start, depth = 0, 0
    for i, word in enumerate(words):
        if word == "," and not depth:
            yield words[start:i]
            start = i + 1
        depth += (word == "(") - (word == ")")
    if start < len(words):
        yield words[start:]


def platform_domains(words):
    for i, word in enumerate(words):
        if word in {"unix", "windows"}:
            yield target_domain([word])
        elif word in {"target_os", "target_family"} or words[i:i + 3] == ["target_vendor", "=", '"apple"']:
            yield target_domain(words[i:i + 3])


def platform(words):
    return bool(list(platform_domains(words)))


def same_platform_scope(owned, condition):
    # A shared Unix file can still contain a Darwin-only branch. Test each OS atom,
    # so a mixed any(macos, loom) cannot hide that branch in an unknown domain.
    return bool(owned) and owned != TARGETS and all(owned <= domain for domain in platform_domains(condition))


def target_domain(words):
    """Conservative upper bound. An unknown predicate cannot narrow ownership."""
    if words == ["unix"] or words == ["target_family", "=", '"unix"']:
        return UNIX
    if words == ["windows"] or words == ["target_family", "=", '"windows"']:
        return {"windows"}
    if words == ["target_vendor", "=", '"apple"']:
        return {"macos", "apple-other"}
    if len(words) == 3 and words[:2] == ["target_os", "="]:
        target = words[2].strip('"')
        return {target} if target in TARGETS else TARGETS
    if words[:2] in (["all", "("], ["any", "("]) and words[-1:] == [")"]:
        domains = [target_domain(p) for p in parts(words[2:-1])]
        return TARGETS.intersection(*domains) if words[0] == "all" else set().union(*domains)
    return TARGETS


@dataclass
class Attribute:
    index: int
    inner: bool
    value: list

    def cfg(self):
        return self.value[2:-1] if self.value[:2] == ["cfg", "("] else None


def attributes(words, start):
    index = start
    result = []
    while words[index:index + 1] == ["#"]:
        left = index + 1
        inner = words[left:left + 1] == ["!"]
        left += inner
        if words[left:left + 1] != ["["]:
            break
        right = end_of(words, left, "]")
        result.append(Attribute(index, inner, words[left + 1:right]))
        index = right + 1
    return result, index


def module_targets(path, name, attrs, files):
    parent = PurePosixPath(path)
    stem = parent.parent if parent.stem in {"lib", "main", "mod"} else parent.with_suffix("")
    base_domain = TARGETS.intersection(*(target_domain(a.cfg()) for a in attrs if a.cfg() is not None))
    default_candidates = [str(stem / (name + ".rs")), str(stem / name / "mod.rs")]
    direct = [PATH.fullmatch(" ".join(a.value)) for a in attrs]
    if any(direct):
        default_candidates = [
            posixpath.normpath(str(parent.parent / m[1])) for m in direct if m
        ]
    crate = parent.parts[:2]
    base = [(p, base_domain) for p in default_candidates if p in files and base_domain]
    routing = set()
    for a in attrs:
        if a.cfg() is not None and platform(a.cfg()):
            routing.add(a.index)
        if a.value[:2] != ["cfg_attr", "("]:
            continue
        args = list(parts(a.value[2:-1]))
        if len(args) != 2 or not platform(args[0]):
            continue
        relative = PATH.fullmatch(" ".join(args[1]))
        domain = target_domain(args[0]) & base_domain
        if relative and domain and domain != TARGETS:
            target = posixpath.normpath(str(parent.parent / relative[1]))
            if target in files and PurePosixPath(target).parts[:2] == crate:
                base.append((target, domain))
                routing.add(a.index)
    # The declaration and selected file must belong to the same crate.
    destinations = [(p, d) for p, d in base if PurePosixPath(p).parts[:2] == crate]
    return destinations, routing


def routable(path, standalone):
    return PurePosixPath(path).parts[2] in {"src", "tests"} and path not in standalone


def inventory(sources, standalone=()):
    parsed = {path: tokens(source) for path, source in sources.items()}
    source_modules = {path for path in sources if routable(path, standalone)}
    destinations = defaultdict(set)
    declarations = defaultdict(list)
    for path, (words, _) in parsed.items():
        if PurePosixPath(path).parts[1] not in BOUNDARIES or not routable(path, standalone):
            continue
        index = 0
        while index < len(words):
            attrs, item = attributes(words, index)
            name = MODULE.match(" ".join(words[item:item + 14]))
            if name:
                targets, routing = module_targets(path, name[1], attrs, source_modules)
                for dest, domain in targets:
                    destinations[dest].update(domain)
                if routing and targets and all(domain != TARGETS for _, domain in targets):
                    declarations[path].append((name[1], routing, targets))
                elif routing and targets and all(a.cfg() is None for a in attrs):
                    # A path-only cfg_attr may route to an OS file from a shared default module.
                    declarations[path].append((name[1], routing, targets))
                index = item + len(name[0].split())
            else:
                index = item + 1

    findings = []
    for path, (words, lines) in parsed.items():
        owner = PurePosixPath(path).parts[1] in BOUNDARIES
        owned = destinations.get(path, TARGETS)
        routes = {index for _, indexes, _ in declarations[path] for index in indexes}
        index = 0
        while index < len(words):
            attrs, item = attributes(words, index)
            if attrs:
                imp = IMPORT.match(" ".join(words[item:item + 14]))
                for a in attrs:
                    if a.value[:2] not in (["cfg", "("], ["cfg_attr", "("]) or not platform(a.value):
                        continue
                    domain = target_domain(a.cfg()) if a.cfg() is not None else TARGETS
                    file_parts = PurePosixPath(path).parts
                    named_test = file_parts[-1].split("_", 1)[0]
                    test_root = (
                        owner and a.inner and a.index == 0 and len(file_parts) == 4
                        and file_parts[2] == "tests"
                    )
                    alias = imp and a.cfg() is not None and any(
                        imp[1] == name and domain != TARGETS
                        and domain <= set().union(*(d for _, d in targets))
                        for name, _, targets in declarations[path]
                    )
                    if owner and (
                        a.index in routes or alias
                        or same_platform_scope(owned, a.value)
                        or (test_root and domain == {named_test})
                    ):
                        continue
                    findings.append((path, lines[a.index], " ".join(a.value), " ".join(words[item:item + 12]), owner))
                index = item
                continue
            if words[index:index + 3] == ["cfg", "!", "("]:
                end = end_of(words, index + 2, ")")
                condition = words[index + 3:end]
                if platform(condition) and not (owner and same_platform_scope(owned, condition)):
                    context = words[max(0, index - 8):index] + words[end + 1:end + 9]
                    findings.append((path, lines[index], "cfg ! ( " + " ".join(condition) + " )", " ".join(context), owner))
                index = end
            index += 1
    return findings


def git(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args]).decode()


def workspace_sources(names, read):
    manifests = sorted(name for name in names if re.fullmatch(r"crates/[^/]+/Cargo\.toml", name))
    selected = set()
    standalone = set()
    for manifest in manifests:
        crate = str(PurePosixPath(manifest).parent)
        manifest_bytes = read(manifest)
        spec = tomllib.loads(manifest_bytes) if manifest_bytes is not None else {}
        package = spec.get("package", {})
        build = package.get("build", "build.rs")
        entrypoints = [build] if isinstance(build, str) else []
        entrypoints.extend(
            item["path"] for kind in ("bench", "example")
            for item in spec.get(kind, []) if "path" in item
        )
        for entry in entrypoints:
            declared = posixpath.normpath(posixpath.join(crate, entry))
            if not declared.startswith(crate + "/") or not declared.endswith(".rs"):
                raise ValueError(f"{manifest}: unsupported Rust entry path {entry!r}")
            if declared in names:
                selected.add(declared)
                standalone.add(declared)
        for name in names:
            relative = name.removeprefix(crate + "/")
            if relative != name and re.fullmatch(r"(?:src|tests|examples|benches)/.+\.rs", relative):
                selected.add(name)
    sources = {}
    for name in sorted(selected):
        source = read(name)
        if source is not None:
            sources[name] = source
    return sources, standalone


def read_worktree(root_fd, name):
    # Use descriptor-relative no-follow opens for every component. The final
    # descriptor is checked again after opening and can never follow a link.
    directory_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    parts = PurePosixPath(name).parts
    try:
        with ExitStack() as close:
            parent_fd = root_fd
            for component in parts[:-1]:
                parent_fd = os.open(component, directory_flags, dir_fd=parent_fd)
                close.callback(os.close, parent_fd)
            fd = os.open(parts[-1], file_flags, dir_fd=parent_fd)
            with os.fdopen(fd, "r", encoding="utf-8") as source:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise ValueError(f"{name}: source is not a regular file")
                return source.read()
    except FileNotFoundError:
        return None  # A tracked file may have been removed in the working tree.
    except OSError as error:
        raise ValueError(f"{name}: cannot open source without following links: {error.strerror}") from error


def load(root, ref=None):
    if ref is not None:
        try:
            tree = git(root, "rev-parse", "--verify", "--end-of-options", ref + "^{tree}").strip()
        except subprocess.CalledProcessError as error:
            raise ValueError(f"cannot resolve Git tree for {ref!r}") from error
        entries = {}
        for record in git(root, "ls-tree", "-r", "-z", tree).split("\0"):
            if record:
                fields, name = record.split("\t", 1)
                entries[name] = fields.split()

        def read(name):
            mode, kind, oid = entries[name]
            if mode not in {"100644", "100755"} or kind != "blob":
                raise ValueError(f"{name}: tracked source is not a regular file (Git mode {mode})")
            return git(root, "cat-file", "blob", oid)

        return workspace_sources(entries.keys(), read)

    if not hasattr(os, "O_NOFOLLOW") or os.open not in os.supports_dir_fd:
        raise ValueError("this host has no descriptor-relative no-follow source reader")
    names = set(git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard").split("\0"))
    fd = os.open(root, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        return workspace_sources(names, lambda name: read_worktree(fd, name))
    finally:
        os.close(fd)


def additions(found, baseline):
    budget = Counter(
        (p, selector, context) for p, _, selector, context, owner in baseline
        if owner or (p, selector) == (API_SNAPSHOT_TEST, API_SNAPSHOT_GUARD)
    )
    for path, line, selector, context, _ in found:
        key = path, selector, context
        if budget[key]:
            budget[key] -= 1
        else:
            yield path, line, selector


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    cli.add_argument("--baseline-ref", help="Reviewed Git revision used as the path/site-specific debt ceiling")
    cli.add_argument("--candidate-ref", help="Read the candidate Git tree instead of the working tree")
    cli.add_argument("--show-baseline", action="store_true", help="Print the explicit reference findings")
    args = cli.parse_args()
    if args.show_baseline and args.baseline_ref is None:
        cli.error("--show-baseline requires --baseline-ref")
    try:
        baseline = inventory(*load(args.root, args.baseline_ref)) if args.baseline_ref is not None else []
        found = inventory(*load(args.root, args.candidate_ref))
    except (OSError, ValueError) as error:
        cli.exit(2, f"platform layout: {error}\n")
    for path, line, selector, _, _ in baseline if args.show_baseline else []:
        print(f"baseline {path}:{line}: {selector}")
    new = list(additions(found, baseline))
    for path, line, selector in new:
        print(f"{path}:{line}: {selector}")
    print(f"platform layout: {len(new)} new or unowned occurrence(s); {len(baseline)} at reference")
    return bool(new)


if __name__ == "__main__":
    raise SystemExit(main())
