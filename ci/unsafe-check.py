#!/usr/bin/env python3
"""Join first-party Rust unsafe source to the individually admitted inventory."""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import platform
from pathlib import Path, PurePosixPath
import re
import shlex
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from typing import Callable

try:
    import tomllib
except ImportError:
    tomllib = None


@dataclass(frozen=True)
class Finding:
    code: str
    path: str | None = None
    byte_offset: int | None = None
    message: str = ""

    def as_json(self):
        return {"code": self.code, "path": self.path,
                "byte_offset": self.byte_offset, "message": self.message}


@dataclass(frozen=True)
class Token:
    value: str
    start: int
    end: int
    kind: str = "punct"


@dataclass(frozen=True)
class Comment:
    start: int
    end: int
    text: str
    kind: str


@dataclass(frozen=True)
class Candidate:
    path: str
    offset: int
    item: str | None
    body: str | None
    form: str
    safety: str | None
    caveat: str | None
    reason: str | None
    foreign: dict | None = None


class Refusal(Exception):
    def __init__(self, code: str, message: str, path: str | None = None,
                 offset: int | None = None):
        super().__init__(message)
        self.finding = Finding(code, path, offset, message)


PROTECTED_LINTS = ("unsafe_code", "unsafe_op_in_unsafe_fn", "unfulfilled_lint_expectations")
# Lint groups that contain a protected lint, or that the checker cannot bound.
WEAKENING_GROUPS = ("warnings", "all", "rust_2024_compatibility")
FUNCTION_QUALIFIERS = ("const", "async", "unsafe", "safe", "default", "extern")
FORM_CODES = {"public": "PublicUnsafe", "test": "TestSite", "unsupported": "UnsupportedForm",
              "owner": "UnsupportedOwner", "syntax": "SourceSyntax"}
TOOL_TIMEOUT_SECONDS = 600


def output(findings: list[Finding], files: int, sites: int, rows: int):
    ordered = sorted(findings, key=lambda f: (f.path or "", -1 if f.byte_offset is None
                                             else f.byte_offset, f.code, f.message))
    return {"schema": 1, "clean": not ordered, "files_scanned": files,
            "sites_seen": sites, "rows_seen": rows,
            "findings": [finding.as_json() for finding in ordered]}


def _id_start(char: str) -> bool:
    return char.isascii() and (char.isalpha() or char == "_")


def _id_continue(char: str) -> bool:
    return _id_start(char) or char.isascii() and char.isdigit()


def _literal_end(text: str, start: int, quote: str, raw_hashes: int | None):
    if raw_hashes is not None:
        terminator = quote + "#" * raw_hashes
        end = text.find(terminator, start)
        if end < 0:
            raise Refusal("SourceSyntax", "unterminated raw literal")
        return end + len(terminator)
    cursor = start
    while cursor < len(text):
        if text[cursor] == "\\":
            cursor += 2
        elif text[cursor] == quote:
            return cursor + 1
        else:
            cursor += 1
    raise Refusal("SourceSyntax", "unterminated literal")


def _inner_attribute_follows(text: str, cursor: int) -> bool:
    """Return whether the first token after a leading #! is [, as rustc decides a shebang."""
    while cursor < len(text):
        if text[cursor].isspace():
            cursor += 1
        elif text.startswith("//", cursor):
            end = text.find("\n", cursor)
            if end < 0:
                return False
            cursor = end + 1
        elif text.startswith("/*", cursor):
            depth = 1
            cursor += 2
            while cursor < len(text) and depth:
                if text.startswith("/*", cursor):
                    depth += 1
                    cursor += 2
                elif text.startswith("*/", cursor):
                    depth -= 1
                    cursor += 2
                else:
                    cursor += 1
            if depth:
                return False
        else:
            return text[cursor] == "["
    return False


def lex(source: bytes, path: str):
    """Return significant tokens, comments and matching delimiter indices."""
    try:
        text = source.decode("utf-8")
    except UnicodeDecodeError as error:
        raise Refusal("InputUnavailable", "source is not UTF-8", path, error.start) from error
    offsets = [0]
    for char in text:
        offsets.append(offsets[-1] + len(char.encode("utf-8")))
    tokens: list[Token] = []
    comments: list[Comment] = []
    cursor = int(text.startswith("\ufeff"))
    if text.startswith("#!", cursor) and not _inner_attribute_follows(text, cursor + 2):
        end = text.find("\n", cursor)
        cursor = len(text) if end < 0 else end + 1
    while cursor < len(text):
        start = cursor
        char = text[cursor]
        if char.isspace():
            cursor += 1
            continue
        if text.startswith("//", cursor):
            end = text.find("\n", cursor)
            cursor = len(text) if end < 0 else end
            comments.append(Comment(offsets[start], offsets[cursor], text[start:cursor],
                                    "doc" if text.startswith(("///", "//!"), start) else "line"))
            continue
        if text.startswith("/*", cursor):
            depth = 1
            cursor += 2
            while cursor < len(text) and depth:
                if text.startswith("/*", cursor):
                    depth += 1
                    cursor += 2
                elif text.startswith("*/", cursor):
                    depth -= 1
                    cursor += 2
                else:
                    cursor += 1
            if depth:
                raise Refusal("SourceSyntax", "unterminated block comment", path, offsets[start])
            comments.append(Comment(offsets[start], offsets[cursor], text[start:cursor],
                                    "doc" if text.startswith(("/**", "/*!"), start) else "block"))
            continue
        prefix = re.match(r"(?:br|cr|rb|rc|r|b|c)(#*)\"", text[cursor:])
        if prefix and (cursor == 0 or not _id_continue(text[cursor - 1])):
            raw = "r" in prefix.group(0)[:-1]
            cursor += prefix.end()
            cursor = _literal_end(text, cursor, '"', len(prefix.group(1)) if raw else None)
            tokens.append(Token(text[start:cursor], offsets[start], offsets[cursor], "literal"))
            continue
        if char == '"':
            cursor = _literal_end(text, cursor + 1, '"', None)
            tokens.append(Token(text[start:cursor], offsets[start], offsets[cursor], "literal"))
            continue
        if char == "'" or char == "b" and text[cursor + 1:cursor + 2] == "'":
            apostrophe = cursor + int(char == "b")
            next_char = text[apostrophe + 1:apostrophe + 2]
            is_char = next_char == "\\" or (apostrophe + 2 < len(text)
                                                and text[apostrophe + 2] == "'")
            if is_char:
                cursor = _literal_end(text, apostrophe + 1, "'", None)
                tokens.append(Token(text[start:cursor], offsets[start], offsets[cursor], "literal"))
                continue
            if not _id_start(next_char):
                raise Refusal("SourceSyntax", "invalid apostrophe", path, offsets[apostrophe])
            cursor = apostrophe + 2
            if (char == "'" and text.startswith("r#", apostrophe + 1)
                    and _id_start(text[apostrophe + 3:apostrophe + 4])):
                cursor = apostrophe + 4
            while cursor < len(text) and _id_continue(text[cursor]):
                cursor += 1
            tokens.append(Token(text[start:cursor], offsets[start], offsets[cursor], "lifetime"))
            continue
        if text.startswith("r#", cursor) and _id_start(text[cursor + 2:cursor + 3]):
            cursor += 3
            while cursor < len(text) and _id_continue(text[cursor]):
                cursor += 1
            tokens.append(Token(text[start:cursor], offsets[start], offsets[cursor], "raw_id"))
            continue
        if _id_start(char):
            cursor += 1
            while cursor < len(text) and _id_continue(text[cursor]):
                cursor += 1
            tokens.append(Token(text[start:cursor], offsets[start], offsets[cursor], "id"))
            continue
        if not char.isascii():
            raise Refusal("SourceSyntax", "non-ASCII code identifier or token", path,
                          offsets[start])
        cursor += 1
        tokens.append(Token(char, offsets[start], offsets[cursor]))
    match: dict[int, int] = {}
    stack: list[int] = []
    opens = {"(": ")", "[": "]", "{": "}"}
    closes = {value: key for key, value in opens.items()}
    for index, token in enumerate(tokens):
        if token.value in opens:
            stack.append(index)
        elif token.value in closes:
            if not stack or tokens[stack[-1]].value != closes[token.value]:
                raise Refusal("SourceSyntax", "unbalanced delimiter", path, token.start)
            beginning = stack.pop()
            match[beginning] = index
            match[index] = beginning
    if stack:
        raise Refusal("SourceSyntax", "unterminated delimiter", path, tokens[stack[-1]].start)
    return tokens, comments, match


def _tokens(tokens, first, last):
    return "".join(token.value for token in tokens[first:last])


def _literal_path(literal: str):
    if literal.startswith('"'):
        value = json.loads(literal)
    else:
        opening = re.match(r'r(#+)?"', literal)
        if opening is None:
            raise ValueError("non-string source path")
        hashes = opening.group(1) or ""
        ending = '"' + hashes
        if not literal.endswith(ending):
            raise ValueError("unterminated raw source path")
        value = literal[opening.end():-len(ending)]
    if not isinstance(value, str):
        raise ValueError("non-string source path")
    return value


def _attribute(tokens, match, index):
    if tokens[index].value != "#":
        return None
    bracket = index + (2 if index + 1 < len(tokens) and tokens[index + 1].value == "!" else 1)
    if bracket >= len(tokens) or tokens[bracket].value != "[":
        return None
    end = match[bracket]
    return (_tokens(tokens, bracket + 1, end), end + 1,
            tokens[index].start, tokens[end].end)


def _cfg_class(attributes: list[str], test_path: bool):
    def requires_test(predicate: str):
        if predicate == "test":
            return True
        if predicate.startswith("all(") and predicate.endswith(")"):
            inner = predicate[4:-1]
            parts = []
            depth = 0
            start = 0
            for index, char in enumerate(inner):
                depth += (char == "(") - (char == ")")
                if char == "," and depth == 0:
                    parts.append(inner[start:index])
                    start = index + 1
            parts.append(inner[start:])
            return any(requires_test(part) for part in parts)
        return False

    predicates = [item[4:-1] for item in attributes if item.startswith("cfg(") and
                  item.endswith(")")]
    if "bench" in attributes or any("test" in item and not requires_test(item)
                                     for item in predicates):
        return "UnsupportedOwner"
    if test_path or "test" in attributes or any(requires_test(item) for item in predicates):
        return "TestSite"
    return None


def _reason(attributes: list[str]):
    found = []
    for item in attributes:
        checked = re.sub(r'"(?:\\.|[^"\\])*"', '""', item)
        if checked.startswith("cfg_attr(") and ("unsafe_code" in checked or
                                               "unsafe_op_in_unsafe_fn" in checked or
                                               "unfulfilled_lint_expectations" in checked):
            raise Refusal("UnsupportedLint", "conditional lint exception")
        lint = re.fullmatch(r"(?:allow|expect)\((.*)\)", checked)
        if lint and "unsafe_code" in lint.group(1).split(","):
            found.append(item)
    if not found:
        return None
    if len(found) != 1:
        raise Refusal("ExceptionMismatch", "multiple item exceptions")
    item = found[0]
    match = re.fullmatch(r'expect\(unsafe_code,reason=(.+)\)', item)
    if not match:
        raise Refusal("ExceptionMismatch", "missing or malformed reasoned item exception")
    literal = match.group(1)
    if literal.startswith("r"):
        opening = re.match(r'r(#+)?"', literal)
        hashes = opening.group(1) or "" if opening else ""
        ending = '"' + hashes
        if opening and literal.endswith(ending) and len(literal) > opening.end() + len(ending):
            return literal[opening.end():-len(ending)]
    elif re.fullmatch(r'"(?:\\.|[^"\\])*"', literal) and len(literal) > 2:
        return literal[1:-1]
    raise Refusal("ExceptionMismatch", "missing or empty reason string")


def _safety(source: bytes, comments: list[Comment], tokens: list[Token],
            unsafe_index: int, match: dict[int, int]):
    unsafe_start = tokens[unsafe_index].start
    boundaries = [unsafe_start]
    # A comment on a containing statement may cover exactly one candidate.
    cursor = unsafe_index - 1
    while cursor >= 0 and tokens[cursor].value not in (";", "{", "}"):
        cursor -= 1
    if cursor + 1 < unsafe_index:
        section = tokens[cursor + 1:unsafe_index]
        if all(token.value != "unsafe" for token in section):
            boundaries.append(section[0].start)
    for boundary in boundaries:
        lines = []
        position = boundary
        for comment in reversed(comments):
            if comment.end > position:
                continue
            if comment.kind != "line" or source[comment.end:position].strip():
                break
            lines.insert(0, comment.text)
            position = comment.start
        if not lines or not lines[0].startswith("// SAFETY:"):
            continue
        if boundary != unsafe_start:
            statement_end = cursor + 1
            while statement_end < len(tokens):
                value = tokens[statement_end].value
                if value == ";":
                    break
                if value in ("(", "[", "{"):
                    statement_end = match[statement_end] + 1
                else:
                    statement_end += 1
            if sum(token.value == "unsafe" for token in tokens[cursor + 1:statement_end]) != 1:
                continue
        argument = [lines[0][len("// SAFETY:"):].removeprefix(" ").rstrip("\r")]
        argument.extend(line[2:].removeprefix(" ").rstrip("\r") for line in lines[1:])
        normalized = " ".join(argument)
        caveat = re.search(r"\(´(cav:[^´]+)´\)", normalized)
        return normalized, caveat.group(1) if caveat else None
    return None, None


@dataclass(frozen=True)
class FunctionScope:
    first: int
    last: int
    item: str | None
    reason: str | None
    fault: str | None
    public: bool


class SourceAnalyzer:
    def __init__(self, path: str, source: bytes, module: tuple[str, ...],
                 target_kind: str, load: Callable[[str], bytes],
                 package: str = "", library: bool = False,
                 private: bool = True, conditional: bool = False,
                 owner_fault: str | None = None):
        self.path = path
        self.source = source
        self.tokens, self.comments, self.match = lex(source, path)
        self.module = module
        self.target_kind = target_kind
        self.load = load
        self.package = package
        self.library = library
        self.private = private
        self.conditional = conditional
        self.owner_fault = owner_fault
        self.functions: list[FunctionScope] = []
        self.macros: list[tuple[int, int]] = []
        self.externs: list[tuple[int, int]] = []
        self.findings: list[Finding] = []
        self.references: list[tuple[str, tuple[str, ...], str, bool, bool, str | None]] = []
        self.foreign: dict[int, dict] = {}

    def _fault(self, attributes, inherited, path):
        if inherited == "UnsupportedOwner" or path.startswith("benches/") or "/benches/" in path:
            return "UnsupportedOwner"
        return _cfg_class(attributes, inherited == "TestSite" or path.startswith("tests/") or
                          "/tests/" in path) or inherited

    def _public_before(self, index: int) -> bool:
        """Return whether a pub qualifier precedes the unsafe function qualifier at index."""
        cursor = index - 1
        while cursor >= 0 and self.tokens[cursor].value in ("const", "async", "default"):
            cursor -= 1
        if cursor >= 0 and self.tokens[cursor].value == ")" and cursor in self.match:
            cursor = self.match[cursor] - 1
        return cursor >= 0 and self.tokens[cursor].value == "pub"

    def _reference(self, value: str, kind: str, module: tuple[str, ...],
                   private: bool = True, conditional: bool = False,
                   fault: str | None = None):
        self.references.append((value, module, kind, private, conditional, fault))

    def _body(self, index: int, end: int):
        cursor = index
        while cursor < end:
            value = self.tokens[cursor].value
            if value == "{":
                return cursor, self.match[cursor]
            if value == ";":
                return None, cursor
            if value in ("(", "["):
                cursor = self.match[cursor] + 1
            else:
                cursor += 1
        return None, end

    def _foreign_safety(self, boundary: int):
        lines = []
        position = boundary
        for comment in reversed(self.comments):
            if comment.end > position:
                continue
            if comment.kind != "line" or self.source[comment.end:position].strip():
                break
            lines.insert(0, comment.text)
            position = comment.start
        if not lines or not lines[0].startswith("// SAFETY:"):
            return None, None
        argument = [lines[0][len("// SAFETY:"):].removeprefix(" ").rstrip("\r")]
        argument.extend(line[2:].removeprefix(" ").rstrip("\r") for line in lines[1:])
        normalized = " ".join(argument)
        caveat = re.search(r"\(´(cav:[^´]+)´\)", normalized)
        return normalized, caveat.group(1) if caveat else None

    def _foreign_members(self, first: int, last: int):
        tokens = self.tokens
        cursor = first
        members = []
        names = set()
        links = set()
        while cursor < last:
            attributes = []
            while cursor < last and tokens[cursor].value == "#":
                parsed = _attribute(tokens, self.match, cursor)
                if parsed is None or cursor + 1 < last and tokens[cursor + 1].value == "!":
                    return None
                value, after, _, _ = parsed
                attributes.append(value)
                cursor = after
            if cursor >= last:
                return None
            if tokens[cursor].value == "pub":
                return None
            kind = tokens[cursor].value
            if kind not in ("fn", "static") or cursor + 1 >= last:
                return None
            name_token = tokens[cursor + 1]
            if name_token.kind != "id":
                return None
            name = name_token.value
            if len(attributes) != 1:
                return None
            link = re.fullmatch(r'link_name="([\x20-\x21\x23-\x5b\x5d-\x7e]+)"', attributes[0])
            if link is None:
                return None
            symbol = link.group(1)
            if name in names or symbol in links:
                return None
            names.add(name)
            links.add(symbol)
            cursor += 2
            if kind == "fn":
                if cursor < last and tokens[cursor].value == "<":
                    cursor += 1
                    if cursor >= last or tokens[cursor].value == ">":
                        return None
                    while cursor < last and tokens[cursor].value != ">":
                        if tokens[cursor].kind != "lifetime":
                            return None
                        cursor += 1
                        if cursor < last and tokens[cursor].value == ":":
                            cursor += 1
                            if cursor >= last or tokens[cursor].kind != "lifetime":
                                return None
                            cursor += 1
                            while cursor + 1 < last and tokens[cursor].value == "+":
                                cursor += 1
                                if tokens[cursor].kind != "lifetime":
                                    return None
                                cursor += 1
                        if cursor < last and tokens[cursor].value == ",":
                            cursor += 1
                        elif cursor < last and tokens[cursor].value != ">":
                            return None
                    if cursor >= last or tokens[cursor].value != ">":
                        return None
                    cursor += 1
                if cursor >= last or tokens[cursor].value != "(":
                    return None
                parameter_end = self.match[cursor]
                if parameter_end >= last:
                    return None
                if any(token.value == "..." for token in tokens[cursor:parameter_end + 1]):
                    return None
                # The lexer emits three punctuators for a variadic argument.
                if "..." in _tokens(tokens, cursor, parameter_end + 1):
                    return None
                cursor = parameter_end + 1
                if cursor + 1 < last and tokens[cursor].value == "-" and tokens[cursor + 1].value == ">":
                    cursor += 2
                    if cursor >= last or tokens[cursor].value in (";", "where", "{"):
                        return None
                elif cursor >= last or tokens[cursor].value != ";":
                    return None
            else:
                if cursor >= last or tokens[cursor].value != ":":
                    return None
                cursor += 1
                if cursor >= last or tokens[cursor].value == ";":
                    return None
            while cursor < last and tokens[cursor].value != ";":
                if tokens[cursor].value in ("where", "{", "}", "="):
                    return None
                if tokens[cursor].value in ("(", "["):
                    cursor = self.match[cursor] + 1
                else:
                    cursor += 1
            if cursor >= last:
                return None
            cursor += 1
            members.append({"kind": kind, "name": name, "link_name": symbol})
        return members or None

    def _foreign_block(self, unsafe_index: int, attributes: list[str], offsets: list[int],
                       module: tuple[str, ...], context: str, inherited: str | None,
                       private: bool, conditional: bool, visibility: bool):
        tokens = self.tokens
        extern_index = unsafe_index + 1
        abi_index = extern_index + 1
        body_index = abi_index + int(abi_index < len(tokens) and tokens[abi_index].kind == "literal")
        if body_index >= len(tokens) or tokens[body_index].value != "{":
            return None
        end = self.match[body_index]
        first = offsets[0] if offsets else tokens[unsafe_index].start
        safety, caveat = self._foreign_safety(first)
        reason = None
        expectation = [item for item in attributes if item.startswith("expect(")]
        if len(expectation) == 1:
            found = re.fullmatch(r'expect\(unsafe_code,reason="([\x20-\x21\x23-\x5b\x5d-\x7e]+)"\)', expectation[0])
            if found:
                reason = found.group(1)
        for attr, offset in zip(attributes, offsets):
            self._lint_attr(attr, offset, False, item_extern=True)
        roster = self._foreign_members(body_index + 1, end)
        member_public = any(tokens[i].value == "pub" for i in range(body_index + 1, end))
        member_conditional = False
        for i in range(body_index + 1, end):
            if tokens[i].value == "#":
                parsed = _attribute(tokens, self.match, i)
                if parsed:
                    self._lint_attr(parsed[0], parsed[2], False)
                    if parsed[0].startswith(("cfg(", "cfg_attr(")):
                        member_conditional = True
        floor = max((token.end for token in tokens if token.end <= first), default=0)
        doc_attached = any(comment.kind == "doc" and
                           comment.text.startswith(("///", "/**")) and
                           floor <= comment.start and comment.end <= tokens[unsafe_index].start
                           for comment in self.comments)
        inner_doc = any(comment.kind == "doc" and
                        comment.text.startswith(("//!", "/*!")) and
                        tokens[body_index].end <= comment.start and
                        comment.end <= tokens[end].start for comment in self.comments)
        fault = self._fault(attributes, inherited, self.path)
        if (context not in ("module", "inline") or not private or visibility or
                not self.library or self.package != "wallet-custody" or
                self.path != "packages/wallet-custody/src/execution.rs" or
                not module or module[0] != "execution" or member_public or conditional or
                any(item.startswith(("cfg(", "cfg_attr(")) for item in attributes)):
            fault = fault or "UnsupportedOwner"
        if abi_index >= len(tokens) or tokens[abi_index].value != '"C"' or roster is None or \
                doc_attached or inner_doc or any(not (item.startswith(("cfg(", "cfg_attr(")) or
                                         item.startswith(("expect(", "allow(", "warn(")) and
                                         "unsafe_code" in item) for item in attributes):
            if fault != "TestSite":
                fault = "UnsupportedForm"
        if any(token.value == "unsafe" for token in tokens[body_index + 1:end]):
            if fault != "TestSite":
                fault = "UnsupportedForm"
        if member_public and fault != "TestSite":
            fault = "UnsupportedOwner"
        if member_conditional and fault != "TestSite":
            fault = "UnsupportedOwner"
        self.foreign[unsafe_index] = {
            "form": "extern-block" if fault is None else
                    "test" if fault == "TestSite" else
                    "owner" if fault == "UnsupportedOwner" else "unsupported",
            "crate": self.package, "module": "::".join(module), "abi": "C",
            "members": roster, "declaration": self.source[first:tokens[end].end].decode("utf-8"),
            "safety": safety, "caveat": caveat, "reason": reason,
            "last": end,
        }
        return end

    def _lint_attr(self, text: str, offset: int, item_function: bool,
                   inside_function: bool = False, item_extern: bool = False):
        checked = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
        if checked.startswith("cfg_attr(") and any(name in checked for name in
                 ("unsafe_code", "unsafe_op_in_unsafe_fn", "unfulfilled_lint_expectations")):
            self.findings.append(Finding("UnsupportedLint", self.path, offset,
                                         "conditional protected lint"))
            return
        lint = re.fullmatch(r"(allow|warn|expect|deny|forbid)\((.*)\)", checked)
        if lint is None:
            return
        level, arguments = lint.groups()
        names = {part for part in arguments.split(",") if part}
        if level in ("allow", "warn", "expect") and names.intersection({"warnings", "all"}):
            self.findings.append(Finding("UnsupportedLint", self.path, offset,
                                         "lint group coverage is not established"))
        if level in ("allow", "warn", "expect") and "rust_2024_compatibility" in names:
            self.findings.append(Finding("BroadException", self.path, offset,
                                         "lint group weakens unsafe_op_in_unsafe_fn"))
        if "unsafe_code" in names and level in ("allow", "warn", "expect") and not item_function and not (item_extern and level == "expect"):
            code = "ExceptionMismatch" if inside_function and level == "expect" else "BroadException"
            self.findings.append(Finding(code, self.path, offset,
                                         "unsafe_code exception is not on its owning item"))
        if names.intersection({"unsafe_op_in_unsafe_fn", "unfulfilled_lint_expectations"}) and level in ("allow", "warn", "expect"):
            self.findings.append(Finding("BroadException", self.path, offset,
                                         "protected lint weakened"))
        if "unsafe_code" in names and level in ("allow", "warn") and (item_function or item_extern):
            self.findings.append(Finding("BroadException", self.path, offset,
                                         "unsafe_code allow or warning"))

    def scan_scope(self, start: int, end: int, module: tuple[str, ...],
                   context: str = "module", inherited: str | None = None,
                   private: bool | None = None, conditional: bool | None = None):
        if private is None:
            private = self.private
        if conditional is None:
            conditional = self.conditional
        index = start
        tokens = self.tokens
        while index + 2 < end and tokens[index].value == "#" and tokens[index + 1].value == "!":
            parsed = _attribute(tokens, self.match, index)
            if parsed is None:
                break
            value, after, offset, _ = parsed
            inherited = self._fault([value], inherited, self.path)
            if value.startswith(("cfg(", "cfg_attr(")):
                conditional = True
            self._lint_attr(value, offset, False, context == "function")
            index = after
        while index < end:
            attributes: list[str] = []
            offsets: list[int] = []
            while index < end and tokens[index].value == "#":
                parsed = _attribute(tokens, self.match, index)
                if parsed is None:
                    break
                value, after, offset, _ = parsed
                attributes.append(value)
                offsets.append(offset)
                index = after
            if index >= end:
                break
            visibility = False
            if tokens[index].value == "pub":
                visibility = True
                index += 1
                if index < end and tokens[index].value == "(":
                    index = self.match[index] + 1
            if index >= end:
                break
            if tokens[index].value == "unsafe" and index + 1 < end and tokens[index + 1].value == "extern":
                last = self._foreign_block(index, attributes, offsets, module, context,
                                           inherited, private, conditional, visibility)
                if last is not None:
                    index = last + 1
                    continue
            qualifier = index
            while qualifier < end and tokens[qualifier].value in FUNCTION_QUALIFIERS:
                qualifier += 1
                if (tokens[qualifier - 1].value == "extern" and qualifier < end
                        and tokens[qualifier].kind == "literal"):
                    qualifier += 1
            if qualifier > index and qualifier < end and tokens[qualifier].value == "fn":
                index = qualifier
            item = tokens[index].value
            if item == "mod" and index + 1 < end and tokens[index + 1].kind in ("id", "raw_id"):
                name = tokens[index + 1].value.removeprefix("r#")
                after = index + 2
                next_fault = self._fault(attributes, inherited, self.path)
                if context not in ("module", "inline") and next_fault != "TestSite":
                    next_fault = "UnsupportedOwner"
                for attr in attributes:
                    if attr.startswith("path="):
                        if context != "module":
                            self.findings.append(Finding("UnclassifiedSource", self.path,
                                                         tokens[index].start,
                                                         "path attribute in inline module"))
                            continue
                        try:
                            literal = _literal_path(attr[5:])
                        except ValueError:
                            self.findings.append(Finding("UnclassifiedSource", self.path,
                                                         tokens[index].start, "computed module path"))
                        else:
                            self._reference(literal, "path", module + (name,),
                                            private and not visibility,
                                            conditional or any(attr.startswith(("cfg(", "cfg_attr("))
                                                               for attr in attributes), next_fault)
                if after < end and tokens[after].value == "{":
                    self.scan_scope(after + 1, self.match[after], module + (name,),
                                    "inline", next_fault, private and not visibility,
                                    conditional or any(attr.startswith(("cfg(", "cfg_attr("))
                                                       for attr in attributes))
                    index = self.match[after] + 1
                elif after < end and tokens[after].value == ";":
                    if not any(attr.startswith("path=") for attr in attributes):
                        self._reference(name, "mod", module + (name,),
                                        private and not visibility,
                                        conditional or any(attr.startswith(("cfg(", "cfg_attr("))
                                                           for attr in attributes), next_fault)
                    index = after + 1
                else:
                    index = after
                for attr, offset in zip(attributes, offsets):
                    self._lint_attr(attr, offset, False)
                continue
            if item == "impl" or item == "trait" or item == "extern":
                body, last = self._body(index + 1, end)
                for attr, offset in zip(attributes, offsets):
                    self._lint_attr(attr, offset, False,
                                    item_extern=item == "extern" and body is not None)
                if body is not None:
                    inner = "trait" if item == "trait" else "extern" if item == "extern" else "impl"
                    name = None
                    if item == "impl":
                        header = tokens[index + 1:body]
                        ids = [t.value for t in header if t.kind == "id"]
                        if "for" not in ids and ids:
                            cursor = index + 1
                            if tokens[cursor].value == "<":
                                depth = 1
                                cursor += 1
                                while cursor < body and depth:
                                    depth += (tokens[cursor].value == "<") - (tokens[cursor].value == ">")
                                    cursor += 1
                            if cursor < body and tokens[cursor].kind == "id":
                                name = tokens[cursor].value
                        if name is None or name in ("const", "dyn", "impl"):
                            inner = "ambiguous_impl"
                    if item == "extern":
                        self.externs.append((body, last))
                        if any(attr.startswith("expect(") and "unsafe_code" in attr
                               for attr in attributes):
                            self.findings.append(Finding("StaleExpectation", self.path,
                                                         tokens[index].start,
                                                         "extern item exception has no unsafe token"))
                    self.scan_scope(body + 1, last, module + ((name,) if name else ()),
                                    inner, self._fault(attributes, inherited, self.path),
                                    private, conditional)
                index = last + 1
                continue
            if item == "fn" and index + 1 < end:
                name = tokens[index + 1].value
                body, last = self._body(index + 2, end)
                fault = self._fault(attributes, inherited, self.path)
                if context in ("trait", "ambiguous_impl", "function", "anonymous"):
                    fault = "UnsupportedOwner"
                if context == "extern":
                    fault = "UnsupportedForm"
                if body is not None:
                    reason = None
                    try:
                        reason = _reason(attributes)
                    except Refusal as error:
                        self.findings.append(Finding(error.finding.code, self.path,
                                                     tokens[index].start, error.finding.message))
                    path = "::".join(module + (name,)) if fault is None else None
                    self.functions.append(FunctionScope(body, last, path, reason, fault, visibility))
                    self.scan_scope(body + 1, last, module, "function", fault,
                                    private, conditional)
                for attr, offset in zip(attributes, offsets):
                    self._lint_attr(attr, offset, True)
                index = last + 1
                continue
            if (item == "macro_rules" and index + 3 < end and tokens[index + 1].value == "!"
                    and tokens[index + 3].value in ("{", "(", "[")):
                body = index + 3
                last = self.match[body]
                self.macros.append((body, last))
                if any(token.value in ("mod", "include") and token.kind == "id"
                       for token in tokens[body + 1:last]):
                    self.findings.append(Finding("UnclassifiedSource", self.path,
                                                 tokens[index].start,
                                                 "macro can produce unassigned Rust source"))
                index = last + 1
                continue
            if index + 2 < end and tokens[index + 1].value == "!" and tokens[index + 2].value in ("{", "(", "["):
                opening = index + 2
                closing = self.match[opening]
                if item == "include" and opening + 1 < closing:
                    parts = tokens[opening + 1:closing]
                    if len(parts) == 1 and parts[0].kind == "literal":
                        try:
                            self._reference(_literal_path(parts[0].value), "include", module,
                                            private, conditional,
                                            inherited if context in ("module", "inline") or
                                            inherited == "TestSite" else "UnsupportedOwner")
                        except ValueError:
                            self.findings.append(Finding("UnclassifiedSource", self.path,
                                                         tokens[index].start, "computed include"))
                    else:
                        self.findings.append(Finding("UnclassifiedSource", self.path,
                                                     tokens[index].start, "computed include"))
                elif item not in ("include_str", "include_bytes"):
                    self.macros.append((opening, closing))
                index = closing + 1
                continue
            for attr, offset in zip(attributes, offsets):
                self._lint_attr(attr, offset, False, context == "function")
            if item == "{" and index in self.match:
                next_context = "anonymous" if context in ("module", "inline") else context
                self.scan_scope(index + 1, self.match[index], module, next_context, inherited,
                                private, conditional)
                index = self.match[index] + 1
            else:
                index += 1

    def candidates(self):
        self.scan_scope(0, len(self.tokens), self.module,
                        inherited=(self.owner_fault or
                                   ("TestSite" if self.target_kind == "test" else
                                    "UnsupportedOwner" if self.target_kind == "bench" else None)))
        candidates = []
        tokens = self.tokens
        for index, token in enumerate(tokens):
            if token.value != "unsafe" or token.kind != "id":
                continue
            foreign = self.foreign.get(index)
            if foreign is not None:
                candidates.append(Candidate(self.path, token.start, None, None,
                                            foreign["form"], foreign["safety"],
                                            foreign["caveat"], foreign["reason"], foreign))
                continue
            nested_foreign = any(first < index < info["last"]
                                 for first, info in self.foreign.items())
            enclosing = [scope for scope in self.functions if scope.first < index < scope.last]
            owner = min(enclosing, key=lambda scope: scope.last - scope.first) if enclosing else None
            macro = any(first < index < last for first, last in self.macros)
            next_index = index + 1
            while next_index < len(tokens) and tokens[next_index].value == "extern":
                next_index += 1
                if next_index < len(tokens) and tokens[next_index].kind == "literal":
                    next_index += 1
            after = tokens[next_index].value if next_index < len(tokens) else ""
            form = "block" if after == "{" and next_index == index + 1 else "unsupported"
            if macro:
                form = "unsupported"
            if nested_foreign:
                form = "unsupported"
            if after == "fn" and next_index + 1 < len(tokens) and tokens[next_index + 1].value == "(":
                form = "unsupported"
            if (after not in ("{", "fn", "impl", "trait", "auto", "static", "(")
                    and next_index == index + 1):
                form = "syntax"
            if after == "fn" and self._public_before(index):
                form = "public"
            if form != "public" and (owner and owner.fault == "TestSite" or self.target_kind == "test"):
                form = "test"
            elif owner and owner.fault == "UnsupportedOwner" and form == "block":
                form = "owner"
            if form == "block" and owner is None:
                form = "owner"
            if form == "block" and owner and owner.public:
                form = "owner"
            if form == "block":
                end = self.match[next_index]
                body = self.source[tokens[next_index].end:tokens[end].start].decode("utf-8")
                safety, caveat = _safety(self.source, self.comments, tokens, index, self.match)
            else:
                body = safety = caveat = None
            candidates.append(Candidate(self.path, token.start, owner.item if owner else None,
                                        body, form, safety, caveat,
                                        owner.reason if owner else None))
        return candidates


def _read_toml(data: bytes, code: str, path: str):
    if tomllib is None:
        raise Refusal("InputUnavailable", "tomllib requires Python 3.11")
    try:
        return tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise Refusal(code, "invalid TOML", path) from error


def _normal_path(path: str):
    parts = PurePosixPath(path).parts
    return bool(path and path == PurePosixPath(path).as_posix() and
                not path.startswith("/") and "\\" not in path and
                not re.match(r"^[A-Za-z]:", path) and
                all(part not in ("", ".", "..") for part in parts))


def inventory(data: bytes | None):
    if data is None:
        return [], []
    try:
        table = _read_toml(data, "InventoryShape", "ci/unsafe-sites.toml")
    except Refusal as error:
        return [], [error.finding]
    if set(table) != {"version", "sites"} or type(table["version"]) is not int or table["version"] != 1 or not isinstance(table["sites"], list):
        return [], [Finding("InventoryShape", "ci/unsafe-sites.toml", None,
                            "expected version 1 and sites array")]
    rows = []
    findings = []
    fields = {"path", "item", "label", "admission", "expression", "safety"}
    foreign_fields = {"form", "crate", "path", "module", "abi", "members",
                      "declaration", "label", "admission", "safety", "reason"}
    seen_rows = set()
    seen_labels = set()
    for number, row in enumerate(table["sites"]):
        if not isinstance(row, dict):
            findings.append(Finding("InventoryShape", "ci/unsafe-sites.toml", None,
                                    f"row {number} is not a table"))
            continue
        if "form" in row:
            roster = row.get("members")
            valid_members = (isinstance(roster, list) and bool(roster) and
                             all(isinstance(item, dict) and set(item) ==
                                 {"kind", "name", "link_name"} and
                                 all(isinstance(value, str) and value for value in item.values()) and
                                 item["kind"] in ("fn", "static") for item in roster))
            if valid_members:
                names = [item["name"] for item in roster]
                links = [item["link_name"] for item in roster]
                valid_members = len(set(names)) == len(names) and len(set(links)) == len(links)
            valid = (set(row) == foreign_fields and row.get("form") == "extern-block" and
                     all(isinstance(row[key], str) and row[key] for key in foreign_fields - {"members"})
                     and valid_members)
        else:
            valid = set(row) == fields and all(isinstance(row[key], str) and row[key]
                                                 for key in fields)
        if not valid:
            findings.append(Finding("InventoryShape", "ci/unsafe-sites.toml", None,
                                    f"row {number} has unsupported shape"))
            continue
        if not _normal_path(row["path"]):
            findings.append(Finding("ForeignSite", row["path"], None,
                                    "inventory path is not repository-relative and normalized"))
            continue
        signature = json.dumps(row, sort_keys=True)
        if signature in seen_rows or row["label"] in seen_labels:
            findings.append(Finding("DuplicateRow", row["path"], None,
                                    "repeated row or Caveat label"))
        seen_rows.add(signature)
        seen_labels.add(row["label"])
        rows.append(row)
    return rows, findings


def _lint_level(value):
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return value.get("level")
    return None


def _flags(args: list[str], path: str):
    findings = []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg in ("--cap-lints", "--force-warn", "--allow", "--warn", "-A", "-W"):
            value = args[index + 1] if index + 1 < len(args) else ""
            index += 2
        elif any(arg.startswith(name + "=") for name in
                 ("--cap-lints", "--force-warn", "--allow", "--warn", "--deny", "--forbid")):
            value = arg.split("=", 1)[1]
            arg = arg.split("=", 1)[0]
            index += 1
        elif arg.startswith(("-A", "-W")):
            value = arg[2:]
            arg = arg[:2]
            index += 1
        elif arg in ("-D", "-F", "--deny", "--forbid"):
            index += 2
            continue
        elif arg.startswith(("-D", "-F")):
            index += 1
            continue
        elif arg in ("--edition", "--crate-name", "--target", "--cfg", "-C", "-L", "--extern"):
            index += 2
            continue
        elif arg.startswith(("--edition=", "--crate-name=", "--target=", "--cfg=", "-C", "-L", "--extern=")):
            index += 1
            continue
        else:
            findings.append(Finding("UnsupportedLint", path, None,
                                    "unclassified compiler option"))
            index += 1
            continue
        value = value.replace("-", "_")
        if arg == "--cap-lints" and value not in ("deny", "forbid"):
            findings.append(Finding("BroadException", path, None, "cap-lints weakens denies"))
        elif arg == "--force-warn" and value in PROTECTED_LINTS + WEAKENING_GROUPS:
            findings.append(Finding("BroadException", path, None, "force-warn weakens deny"))
        elif arg in ("-A", "-W", "--allow", "--warn") and value in PROTECTED_LINTS + WEAKENING_GROUPS:
            findings.append(Finding("BroadException", path, None, "lint flag weakens deny"))
    return findings


def check_lints(root: Path, snapshot: dict[str, bytes], members: list[str],
                environment: dict[str, str]):
    findings = []
    root_table = _read_toml(snapshot["Cargo.toml"], "InputUnavailable", "Cargo.toml")
    rust = root_table.get("workspace", {}).get("lints", {}).get("rust", {})
    for name in ("unsafe_code", "unsafe_op_in_unsafe_fn", "unfulfilled_lint_expectations"):
        if _lint_level(rust.get(name)) not in ("deny", "forbid"):
            findings.append(Finding("LintInheritance", "Cargo.toml", None,
                                    f"root {name} is not denied"))
    for member in members:
        path = f"{member}/Cargo.toml" if member else "Cargo.toml"
        table = _read_toml(snapshot[path], "InputUnavailable", path)
        if table.get("lints", {}).get("workspace") is not True:
            findings.append(Finding("LintInheritance", path, None,
                                    "crate does not inherit workspace lints"))
    flag_variables = ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS"]
    flag_variables.extend(sorted(name for name in environment if name.startswith("CARGO_TARGET_")
                                 and name.endswith("_RUSTFLAGS")))
    for name in flag_variables:
        if environment.get(name):
            args = (environment[name].split("\x1f") if name == "CARGO_ENCODED_RUSTFLAGS"
                    else shlex.split(environment[name]))
            findings.extend(_flags(args, name))
    for name in ("RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_RUSTC",
                 "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"):
        if environment.get(name):
            findings.append(Finding("UnsupportedLint", name, None,
                                    "compiler or wrapper override is unclassified"))
    for path in _config_paths(root, environment):
        if not path.is_file():
            continue
        table = _read_toml(path.read_bytes(), "InputUnavailable", str(path))
        configs = [table.get("build", {})]
        configs.extend(value for value in table.get("target", {}).values()
                       if isinstance(value, dict))
        for config in configs:
            value = config.get("rustflags")
            if value is not None:
                if isinstance(value, str):
                    findings.extend(_flags(shlex.split(value), str(path)))
                elif isinstance(value, list) and all(isinstance(part, str) for part in value):
                    findings.extend(_flags(value, str(path)))
                else:
                    findings.append(Finding("UnsupportedLint", str(path), None,
                                            "unclassified cargo rustflags"))
        if any(table.get("build", {}).get(key) for key in
               ("rustc", "rustc-wrapper", "rustc-workspace-wrapper")):
            findings.append(Finding("UnsupportedLint", str(path), None,
                                    "unclassified cargo compiler or wrapper"))
    return findings


def _config_paths(root: Path, environment: dict[str, str]):
    config_paths = [root / ".cargo" / "config", root / ".cargo" / "config.toml"]
    for parent in root.parents:
        config_paths.extend((parent / ".cargo" / "config", parent / ".cargo" / "config.toml"))
    cargo_home = Path(environment.get("CARGO_HOME", str(Path.home() / ".cargo")))
    config_paths.extend((cargo_home / "config", cargo_home / "config.toml"))
    return list(dict.fromkeys(config_paths))


def _config_snapshot(root: Path, environment: dict[str, str]):
    result = {}
    for path in _config_paths(root, environment):
        if not path.is_file():
            continue
        result[str(path)] = path.read_bytes()
    return result


def _inside(path: Path, root: Path):
    try:
        return path.resolve().is_relative_to(root)
    except OSError:
        return False


def snapshot_tree(root: Path, excluded: set[str]):
    result: dict[str, bytes] = {}
    symlinks = []
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        files.sort()
        base = Path(directory)
        for name in dirs:
            path = base / name
            if path.is_symlink():
                symlinks.append(path.relative_to(root).as_posix())
        dirs[:] = [name for name in dirs if not (base / name).is_relative_to(root / ".git")
                   and not any((base / name).is_relative_to(root / part) for part in excluded)
                   and not (base / name).is_symlink()]
        for name in files:
            path = base / name
            relative = path.relative_to(root).as_posix()
            if any(path.is_relative_to(root / part) for part in excluded):
                continue
            if path.is_symlink():
                if path.suffix == ".rs" or name == "Cargo.toml" or relative == "ci/unsafe-sites.toml":
                    symlinks.append(relative)
            elif path.is_file():
                try:
                    result[relative] = path.read_bytes()
                except OSError as error:
                    raise Refusal("InputUnavailable", f"cannot read {relative}", relative) from error
    return result, symlinks


def _run(args: list[str], root: Path):
    """Run one child tool from an argument list, bounded, with no shell and no input."""
    try:
        return subprocess.run(args, cwd=root, stdin=subprocess.DEVNULL, capture_output=True,
                              check=False, timeout=TOOL_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        message = f"{args[0]} exceeded {TOOL_TIMEOUT_SECONDS} s\n"
        return subprocess.CompletedProcess(args, 124, b"", message.encode())
    except OSError as error:
        message = f"{args[0]} unavailable: {type(error).__name__}\n"
        return subprocess.CompletedProcess(args, 127, b"", message.encode())


def git_paths(root: Path, runner):
    paths = set()
    tracked = set()
    for args in (["git", "ls-files", "--cached", "-z"],
                 ["git", "ls-files", "--others", "--exclude-standard", "-z"],
                 ["git", "ls-files", "--others", "--ignored", "--exclude-standard", "-z"]):
        result = runner(args, root)
        if result.returncode:
            raise Refusal("InputUnavailable", "Git enumeration failed")
        listed = {part.decode("utf-8") for part in result.stdout.split(b"\0") if part}
        paths.update(listed)
        if "--cached" in args:
            tracked = listed
    return paths, tracked


def discover(root: Path, runner, environment):
    repo = runner(["git", "rev-parse", "--show-toplevel"], root)
    if repo.returncode or Path(repo.stdout.decode().strip()).resolve() != root:
        raise Refusal("InputUnavailable", "root is not the staged Git worktree")
    target = Path(environment.get("CARGO_TARGET_DIR", str(root / "target")))
    if not target.is_absolute():
        target = root / target
    if target.resolve() == root:
        raise Refusal("SourceEscape", "target directory overlaps repository root")
    excluded = {"target"}
    if target.resolve().is_relative_to(root):
        excluded.add(target.resolve().relative_to(root).as_posix())
    frozen, symlinks = snapshot_tree(root, excluded)
    git_set, tracked = git_paths(root, runner)
    findings = []
    if "Cargo.toml" not in tracked:
        raise Refusal("InputUnavailable", "root manifest is not in the staged snapshot")
    if any(any((root / path).is_relative_to(root / part) for part in excluded)
           and (path.endswith(".rs") or path.endswith("Cargo.toml"))
           for path in tracked):
        findings.append(Finding("SourceEscape", None, None,
                                "build output overlaps tracked source or manifest"))
    if "Cargo.toml" not in frozen:
        raise Refusal("InputUnavailable", "root Cargo.toml is absent")
    if not set(frozen).issubset(git_set):
        raise Refusal("InputUnavailable", "filesystem and Git enumeration disagree")
    findings.extend(Finding("SourceEscape", path, None, "source symlink is not scanned")
                    for path in symlinks)
    root_table = _read_toml(frozen["Cargo.toml"], "InputUnavailable", "Cargo.toml")
    names = root_table.get("workspace", {}).get("members", [])
    if not isinstance(names, list) or not all(isinstance(value, str) for value in names):
        raise Refusal("InputUnavailable", "workspace members are not a string list")
    members = []
    manifests = {path for path in frozen if path.endswith("Cargo.toml")}
    for pattern in names:
        paths = sorted(path for path in manifests if
                       fnmatch.fnmatch(path, f"{pattern}/Cargo.toml"))
        if not paths:
            findings.append(Finding("SourceEscape", pattern, None,
                                    "workspace member does not resolve"))
        members.extend(path.removesuffix("/Cargo.toml") for path in paths)
    if "package" in root_table:
        members.insert(0, "")
    accounted = {"Cargo.toml"} | {f"{member}/Cargo.toml" for member in members if member}
    for path in sorted(manifests - accounted):
        findings.append(Finding("SourceEscape", path, None,
                                "unaccounted first-party manifest"))
    for member in members:
        path = f"{member}/Cargo.toml" if member else "Cargo.toml"
        table = _read_toml(frozen[path], "InputUnavailable", path)
        groups = [table]
        groups.extend(value for value in table.get("target", {}).values()
                      if isinstance(value, dict))
        for container in groups:
            for group in ("dependencies", "dev-dependencies", "build-dependencies"):
                for value in container.get(group, {}).values():
                    if isinstance(value, dict) and "path" in value:
                        dependency = (root / member / value["path"]).resolve()
                        if (not dependency.is_relative_to(root) or
                                dependency.relative_to(root).as_posix() + "/Cargo.toml" not in accounted):
                            findings.append(Finding("SourceEscape", path, None,
                                                    "local dependency escapes workspace"))
    for value in root_table.get("workspace", {}).get("dependencies", {}).values():
        if isinstance(value, dict) and "path" in value:
            dependency = (root / value["path"]).resolve()
            if (not dependency.is_relative_to(root) or
                    dependency.relative_to(root).as_posix() + "/Cargo.toml" not in accounted):
                findings.append(Finding("SourceEscape", "Cargo.toml", None,
                                        "workspace dependency escapes first-party closure"))
    for path in sorted(git_set):
        if path.endswith(".rs") and path not in frozen and not any(
                (root / path).is_relative_to(root / part) for part in excluded):
            findings.append(Finding("SourceEscape", path, None,
                                    "Git source absent from filesystem closure"))
    return frozen, members, findings, excluded, symlinks, git_set, tracked


def _target_paths(member: str, table: dict, frozen: dict[str, bytes]):
    base = f"{member}/" if member else ""
    package = table.get("package", {})
    targets = []
    explicit = set()
    for kind, folder in (("lib", "lib"), ("bin", "bin"), ("example", "examples"),
                         ("test", "tests"), ("bench", "benches")):
        entries = [table[kind]] if kind == "lib" and isinstance(table.get(kind), dict) else table.get(kind, [])
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            default = f"src/{'lib' if kind == 'lib' else 'main'}.rs" if kind in ("lib", "bin") else f"{folder}/{entry.get('name', '')}.rs"
            path = base + entry.get("path", default)
            explicit.add((kind, path))
            targets.append((path, "test" if kind == "test" else
                            "bench" if kind == "bench" else "normal", kind == "lib"))
    build = package.get("build", True)
    if isinstance(build, str):
        targets.append((base + build, "normal", False))
    defaults = (("src/lib.rs", "normal", "lib" not in table, "lib", True),
                ("src/main.rs", "normal", package.get("autobins", True), "bin", False),
                ("build.rs", "normal", build is True, "build", False))
    for relative, kind, enabled, target_kind, library in defaults:
        path = base + relative
        if enabled and path in frozen and (target_kind, path) not in explicit:
            targets.append((path, kind, library))
    for folder, kind, target_kind in (("examples", "normal", "example"),
                                      ("tests", "test", "test"),
                                      ("benches", "bench", "bench")):
        if package.get("auto" + folder, True) is False:
            continue
        for path in frozen:
            if (path.startswith(base + folder + "/") and path.endswith(".rs") and
                    path.count("/") == (base + folder).count("/") + 1 and
                    (target_kind, path) not in explicit):
                targets.append((path, kind, False))
    return targets


def analyze_sources(root: Path, frozen: dict[str, bytes], members: list[str]):
    findings: list[Finding] = []
    candidates: list[Candidate] = []
    functions: list[tuple[str, FunctionScope]] = []
    resolved: dict[str, set[str]] = {}
    seen: set[tuple[str, tuple[str, ...], str, str, str, bool, bool, bool,
                    str | None]] = set()
    targets: list[tuple[str, str, str, bool]] = []
    for member in members:
        manifest_path = f"{member}/Cargo.toml" if member else "Cargo.toml"
        table = _read_toml(frozen[manifest_path], "InputUnavailable", manifest_path)
        package = table.get("package", {}).get("name", "")
        targets.extend((path, kind, package, library)
                       for path, kind, library in _target_paths(member, table, frozen))
    for target, kind, _, _ in targets:
        if target not in frozen:
            findings.append(Finding("SourceEscape", target, None,
                                    "declared target is outside scanned closure"))

    def visit(path: str, module: tuple[str, ...], kind: str, origin: str,
              package: str, library: bool, private: bool = True,
              conditional: bool = False, owner_fault: str | None = None):
        key = (path, module, kind, origin, package, library, private,
               conditional, owner_fault)
        if key in seen:
            return
        seen.add(key)
        if path not in frozen:
            findings.append(Finding("SourceEscape", path, None,
                                    "referenced Rust source is absent"))
            return
        resolved.setdefault(path, set()).add(
            f"{origin}:{package}:{library}:{'::'.join(module)}:"
            f"{private}:{conditional}:{owner_fault}")
        try:
            analyzer = SourceAnalyzer(path, frozen[path], module, kind,
                                      lambda name: frozen[name], package, library,
                                      private, conditional, owner_fault)
            candidates.extend(analyzer.candidates())
            functions.extend((path, scope) for scope in analyzer.functions)
            findings.extend(analyzer.findings)
        except Refusal as error:
            findings.append(error.finding)
            return
        for value, next_module, reference_kind, next_private, next_conditional, next_fault in analyzer.references:
            containing = root / path
            if reference_kind == "mod":
                directory = containing.parent
                if containing.name not in ("lib.rs", "main.rs", "mod.rs"):
                    directory = directory / containing.stem
                choices = [directory / f"{value}.rs", directory / value / "mod.rs"]
                paths = [candidate for candidate in choices if candidate.is_file()]
                if len(paths) != 1:
                    findings.append(Finding("UnclassifiedSource", path, None,
                                            "module path is absent or ambiguous"))
                    continue
                target = paths[0]
            else:
                target = containing.parent / value
            if not _inside(target, root):
                findings.append(Finding("SourceEscape", path, None,
                                        "source reference escapes repository"))
                continue
            target_path = target.resolve().relative_to(root).as_posix()
            if target.is_symlink():
                findings.append(Finding("SourceEscape", target_path, None,
                                        "source reference uses symlink"))
                continue
            if target_path not in frozen:
                findings.append(Finding("SourceEscape", target_path, None,
                                        "source reference leaves scanned closure"))
                continue
            visit(target_path, next_module, kind, origin, package, library,
                  next_private, next_conditional, next_fault)

    for target, kind, package, library in targets:
        if target in frozen:
            visit(target, (), kind, target, package, library)
    for path in sorted(frozen):
        if not path.endswith(".rs") or path in resolved:
            continue
        kind = "test" if "/tests/" in path or path.startswith("tests/") else "normal"
        try:
            analyzer = SourceAnalyzer(path, frozen[path], (), kind, lambda name: frozen[name])
            for candidate in analyzer.candidates():
                candidates.append(Candidate(candidate.path, candidate.offset, None,
                                            candidate.body, candidate.form if kind == "test" else "owner",
                                            candidate.safety, candidate.caveat, candidate.reason))
            findings.extend(analyzer.findings)
            functions.extend((path, scope) for scope in analyzer.functions)
        except Refusal as error:
            findings.append(error.finding)
    for candidate in candidates:
        if len(resolved.get(candidate.path, ())) > 1 and candidate.form in ("block", "extern-block"):
            findings.append(Finding("UnsupportedOwner", candidate.path, candidate.offset,
                                    "source has ambiguous crate or module identity"))
    owners: dict[tuple[str, str], int] = {}
    for path, scope in functions:
        if scope.item:
            key = (path, scope.item)
            owners[key] = owners.get(key, 0) + 1
    for (path, item), count in owners.items():
        if count > 1:
            findings.append(Finding("UnsupportedOwner", path, None,
                                    f"ambiguous repeated private item {item}"))
    return candidates, functions, findings, resolved


def parse_checked_labels(report: bytes, export: bytes):
    try:
        lines = [json.loads(line) for line in report.splitlines() if line.strip()]
    except (ValueError, UnicodeDecodeError) as error:
        raise Refusal("LabelEvidenceUnavailable", "malformed label check result") from error
    result = next((line for line in reversed(lines) if "clean" in line), None)
    if not isinstance(result, dict) or result.get("clean") is not True or any(
            result.get(key) != 0 for key in ("failures", "warnings", "deferred")):
        raise Refusal("LabelEvidenceUnavailable", "label check is not clean")
    try:
        table = _read_toml(export, "LabelEvidenceUnavailable", "local-labels.toml")
    except Refusal as error:
        raise Refusal("LabelEvidenceUnavailable", error.finding.message) from error
    if table.get("namespace") != "class.linter.labels" or table.get("version") != [1, 0, 0] or not isinstance(table.get("labels"), list):
        raise Refusal("LabelEvidenceUnavailable", "incompatible local label export")
    labels = {}
    for entry in table["labels"]:
        if not isinstance(entry, dict) or not all(isinstance(entry.get(key), str)
                                                  for key in ("label", "kind", "file")):
            raise Refusal("LabelEvidenceUnavailable", "malformed local label entry")
        labels[entry["label"]] = entry
    return labels


def label_tools(root: Path, runner):
    tool = "superloop-lint"
    result = runner([tool, "check", "--root", str(root)], root)
    if result.stderr:
        sys.stderr.buffer.write(result.stderr)
    if result.returncode:
        if result.stdout:
            sys.stderr.buffer.write(result.stdout)
        raise Refusal("LabelEvidenceUnavailable", "label checker failed")
    with tempfile.TemporaryDirectory(prefix="unsafe-check-labels-") as directory:
        if Path(directory).resolve().is_relative_to(root):
            raise Refusal("LabelEvidenceUnavailable",
                          "temporary label export would be written inside the checked tree")
        path = Path(directory) / "local-labels.toml"
        export = runner([tool, "export", "--root", str(root), "--owner",
                         "DESCRIPTORWALLET", "--out", str(path)], root)
        if export.stderr:
            sys.stderr.buffer.write(export.stderr)
        if export.returncode or not path.is_file():
            if export.stdout:
                sys.stderr.buffer.write(export.stdout)
            raise Refusal("LabelEvidenceUnavailable", "label export failed")
        return parse_checked_labels(result.stdout, path.read_bytes())


def form_findings(candidates: list[Candidate]):
    """Refuse every unsafe token without a supported private-block identity, whatever the inventory."""
    return [Finding(FORM_CODES[candidate.form], candidate.path, candidate.offset,
                    "unsafe token has no supported private-block identity")
            for candidate in candidates if candidate.form in FORM_CODES]


def join(candidates: list[Candidate], functions: list[tuple[str, FunctionScope]],
         rows: list[dict], labels: dict, resolved: dict[str, set[str]]):
    findings: list[Finding] = []
    ordinary = [candidate for candidate in candidates if candidate.form == "block"]
    foreign = [candidate for candidate in candidates if candidate.form == "extern-block"]
    valid_rows = []
    for row in rows:
        if row["path"] not in resolved or len(resolved[row["path"]]) != 1:
            findings.append(Finding("ForeignSite", row["path"], None,
                                    "row does not name one scanned crate source"))
            continue
        caveat = labels.get(row["label"])
        decision = labels.get(row["admission"])
        if not caveat or caveat["kind"] != "cav" or not decision or decision["kind"] != "dec":
            findings.append(Finding("LabelMismatch", row["path"], None,
                                    "row requires local Caveat and Decision labels"))
        valid_rows.append(row)
    grouped: dict[tuple[str, str], list[dict]] = {}
    for row in valid_rows:
        if row.get("form") == "extern-block":
            continue
        grouped.setdefault((row["path"], row["item"]), []).append(row)
    consumed: dict[int, int] = {}
    for candidate in ordinary:
        key = (candidate.path, candidate.item or "")
        group = grouped.get(key, [])
        if candidate.safety is None or candidate.caveat is None:
            findings.append(Finding("SafetyMismatch", candidate.path, candidate.offset,
                                    "missing adjacent SAFETY argument or Caveat"))
            if not group:
                findings.append(Finding("ExtraSite", candidate.path, candidate.offset,
                                        "source block has no row"))
            continue
        row = next((entry for entry in group if entry["label"] == candidate.caveat), None)
        if row is None:
            if group:
                findings.append(Finding("SafetyMismatch", candidate.path, candidate.offset,
                                        "SAFETY Caveat differs from inventory row"))
            findings.append(Finding("ExtraSite", candidate.path, candidate.offset,
                                    "source Caveat has no row in its item"))
            continue
        identity = id(row)
        consumed[identity] = consumed.get(identity, 0) + 1
        if consumed[identity] > 1:
            findings.append(Finding("DuplicateSite", candidate.path, candidate.offset,
                                    "row Caveat assigned to multiple source blocks"))
            continue
        expected_safety = " ".join(row["safety"].replace("\r\n", "\n")
                                   .replace("\r", "\n").split("\n"))
        if candidate.safety != expected_safety:
            findings.append(Finding("SafetyMismatch", candidate.path, candidate.offset,
                                    "SAFETY argument differs from row"))
            continue
        if candidate.body != row["expression"]:
            findings.append(Finding("ChangedSite", candidate.path, candidate.offset,
                                    "unsafe body differs from admitted expression"))
            continue
        if candidate.reason is None:
            findings.append(Finding("ExceptionMismatch", candidate.path, candidate.offset,
                                    "private owner lacks reasoned expectation"))
    foreign_rows: dict[str, list[dict]] = {}
    for row in valid_rows:
        if row.get("form") == "extern-block":
            foreign_rows.setdefault(row["path"], []).append(row)
    for candidate in foreign:
        group = foreign_rows.get(candidate.path, [])
        if candidate.safety is None or candidate.caveat is None:
            findings.append(Finding("SafetyMismatch", candidate.path, candidate.offset,
                                    "missing adjacent SAFETY argument or Caveat"))
            if not group:
                findings.append(Finding("ExtraSite", candidate.path, candidate.offset,
                                        "source foreign block has no row"))
            continue
        row = next((entry for entry in group if entry["label"] == candidate.caveat), None)
        if row is None:
            if group:
                findings.append(Finding("SafetyMismatch", candidate.path, candidate.offset,
                                        "SAFETY Caveat differs from inventory row"))
            findings.append(Finding("ExtraSite", candidate.path, candidate.offset,
                                    "source Caveat has no foreign row"))
            continue
        identity = id(row)
        consumed[identity] = consumed.get(identity, 0) + 1
        if consumed[identity] > 1:
            findings.append(Finding("DuplicateSite", candidate.path, candidate.offset,
                                    "row Caveat assigned to multiple source blocks"))
            continue
        expected_safety = " ".join(row["safety"].replace("\r\n", "\n")
                                   .replace("\r", "\n").split("\n"))
        if candidate.safety != expected_safety:
            findings.append(Finding("SafetyMismatch", candidate.path, candidate.offset,
                                    "SAFETY argument differs from row"))
            continue
        info = candidate.foreign
        if (row["crate"] != info["crate"] or row["module"] != info["module"] or
                row["abi"] != info["abi"] or row["members"] != info["members"]):
            findings.append(Finding("ChangedSite", candidate.path, candidate.offset,
                                    "foreign identity or roster differs from row"))
            continue
        if candidate.reason is None or candidate.reason != row["reason"]:
            findings.append(Finding("ExceptionMismatch", candidate.path, candidate.offset,
                                    "foreign block exception differs from row"))
            continue
        if info["declaration"] != row["declaration"]:
            findings.append(Finding("ChangedSite", candidate.path, candidate.offset,
                                    "foreign declaration bytes differ from row"))
    for row in valid_rows:
        if id(row) not in consumed:
            findings.append(Finding("MissingSite", row["path"], None,
                                    "inventory row has no matching source block"))
    for path, scope in functions:
        if scope.reason is None:
            continue
        if not any(candidate.path == path and candidate.item == scope.item and
                   candidate.form == "block" for candidate in ordinary):
            findings.append(Finding("StaleExpectation", path, None,
                                    "item exception has no owned unsafe source block"))
    return findings


def run_check(root: Path, runner=_run, environment=None, snapshotter=snapshot_tree):
    environment = dict(os.environ) if environment is None else environment
    files = sites = rows_seen = 0
    findings = []
    try:
        if sys.version_info < (3, 11) or tomllib is None:
            raise Refusal("InputUnavailable", "Python 3.11 and tomllib are required")
        if sys.platform != "linux" or platform.machine() != "x86_64":
            raise Refusal("InputUnavailable", "supported Linux x86_64 target is required")
        root = root.resolve(strict=True)
        frozen, members, discovery_findings, excluded, source_links, listed, staged = discover(
            root, runner, environment)
        files = sum(path.endswith(".rs") for path in frozen)
        findings.extend(discovery_findings)
        candidates, functions, source_findings, resolved = analyze_sources(root, frozen, members)
        sites = len(candidates)
        findings.extend(source_findings)
        parsed_rows, row_findings = inventory(frozen.get("ci/unsafe-sites.toml"))
        rows_seen = len(parsed_rows)
        findings.extend(row_findings)
        configs = _config_snapshot(root, environment)
        findings.extend(check_lints(root, frozen, members, environment))
        labels = label_tools(root, runner)
        after, later_links = snapshotter(root, excluded)
        if (after != frozen or later_links != source_links or
                _config_snapshot(root, environment) != configs or
                git_paths(root, runner) != (listed, staged)):
            raise Refusal("InputChanged", "input bytes or membership changed")
        suppressed = {finding.path for finding in source_findings if finding.code in
                      ("SourceSyntax", "UnsupportedOwner", "SourceEscape", "UnclassifiedSource")}
        candidates = [candidate for candidate in candidates if candidate.path not in suppressed]
        parsed_rows = [row for row in parsed_rows if row["path"] not in suppressed]
        findings.extend(form_findings(candidates))
        if not row_findings:
            findings.extend(join(candidates, functions, parsed_rows, labels, resolved))
        after_join, later_links = snapshotter(root, excluded)
        if (after_join != frozen or later_links != source_links or
                _config_snapshot(root, environment) != configs or
                git_paths(root, runner) != (listed, staged)):
            raise Refusal("InputChanged", "input bytes or membership changed")
    except Refusal as error:
        findings.append(error.finding)
    except (OSError, UnicodeError, KeyError, TypeError, ValueError) as error:
        findings.append(Finding("InputUnavailable", None, None,
                                f"input or tool unavailable: {type(error).__name__}"))
    except Exception as error:  # A checker fault must never read as a refusal or as clean.
        findings.append(Finding("InputUnavailable", None, None,
                                f"checker failure: {type(error).__name__}"))
    fatal = {"InputUnavailable", "InputChanged", "LabelEvidenceUnavailable", "Usage"}
    exit_code = 2 if any(f.code in fatal for f in findings) else 1 if findings else 0
    return output(findings, files, sites, rows_seen), exit_code


def main(argv=None):
    parser = argparse.ArgumentParser(prog="unsafe-check.py", add_help=True)
    parser.add_argument("--root", required=True, type=Path)
    try:
        args = parser.parse_args(argv)
    except SystemExit as error:
        if error.code == 0:
            return 0
        print(json.dumps(output([Finding("Usage", None, None,
                                         "--root PATH is required")], 0, 0, 0),
                         ensure_ascii=False, sort_keys=True))
        return 2
    result, status = run_check(args.root)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return status


if __name__ == "__main__":
    raise SystemExit(main())




