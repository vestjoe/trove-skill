"""Metasploit ``creds -o`` CSV exports to credentials, without assuming a successful login."""

from __future__ import annotations

import csv
import io
import ipaddress
import re
from typing import Any, Iterator

from lootlib import records
from lootlib.encoding import NotText, text_of
from lootlib.parsers import Input, ParserError, creds
from lootlib.prov import TOOL, cite

NAME = "metasploit"
HEADERS = ("id", "host", "origin", "service", "public", "private", "realm", "private_type", "JtR Format",
           "cracked_password")
NTLM = re.compile(r"(?:(?P<lm>[0-9a-fA-F]{32}):)?(?P<nt>[0-9a-fA-F]{32})")
CELL = re.compile(rb'"(?:[^"]|"")*"|[^,"\r\n]*')
METADATA = {"id": "id", "host": "host", "origin": "origin", "service": "service",
            "private_type": "private_type", "JtR Format": "jtr_format", "cracked_password": "cracked_password"}


def _header(values: list[str]) -> bool:
    return len(values) == len(set(values)) and set(HEADERS) <= set(values)


def sniff(data: bytes, hint: str | None = None) -> bool:
    try:
        header = data.partition(b"\n")[0].decode("utf-8")
        return _header(next(csv.reader([header], strict=True)))
    except (UnicodeDecodeError, csv.Error, StopIteration):
        return False


def _rows(raw: Input) -> Iterator[tuple[int, list[tuple[str, dict[str, Any]]]]]:
    """Decode CSV with the standard reader and quote each cell's original bytes, including escapes."""
    try:
        text = text_of(raw.data)
        stream = io.StringIO(text, newline="")
    except NotText as err:
        raise ParserError(str(err)) from err
    reader = csv.reader(stream, strict=True)
    offset, before = 0, 0
    try:
        for values in reader:
            after = stream.tell()
            encoded = text[before:after].encode("utf-8")
            cells, at = [], 0
            for index, value in enumerate(values):
                match = CELL.match(encoded, at)
                if match is None:
                    raise ParserError(f"invalid CSV quoting at line {reader.line_num}")
                end = match.end()
                cells.append((value, cite(raw.blob, raw.data, offset + at, offset + end, TOOL, raw.source)))
                tail = encoded[end:]
                if index < len(values) - 1:
                    valid = tail.startswith(b",")
                else:
                    valid = tail in (b"", b"\n", b"\r\n", b"\r")
                if not valid:
                    raise ParserError(f"invalid CSV quoting at line {reader.line_num}")
                at = end + 1
            yield reader.line_num, cells
            offset += len(encoded)
            before = after
    except csv.Error as err:
        raise ParserError(f"invalid CSV at line {reader.line_num}: {err}") from err


def parse(raw: Input) -> list[dict[str, Any]]:
    rows = _rows(raw)
    _, header = next(rows, (0, []))
    names = [value for value, _ in header]
    if not _header(names):
        raise ParserError("not a Metasploit creds CSV header")
    held: dict[str, dict[str, Any]] = {}
    for line, cells in rows:
        if not cells:
            continue
        if len(cells) != len(names):
            raw.notices.append(f"line {line}: expected {len(names)} CSV fields, got {len(cells)}; row not read")
            continue
        row = dict(zip(names, cells))
        kind, secret = row["private_type"][0].casefold(), row["private"][0]
        if kind not in ("password", "ntlm hash"):
            raw.notices.append(f"line {line}: unsupported private_type {kind!r}; row kept in the stored CSV")
            continue
        if not row["public"][0] or not secret:
            raw.notices.append(f"line {line}: empty public or private field; row not read")
            continue
        pair = NTLM.fullmatch(secret) if kind == "ntlm hash" else None
        if kind == "ntlm hash" and pair is None:
            raw.notices.append(f"line {line}: malformed NTLM hash (expected NT or LM:NT); row not read")
            continue
        origin = row["origin"][0]
        for column in ("host", "origin"):
            if row[column][0]:
                try:
                    ipaddress.ip_address(row[column][0])
                except ValueError:
                    raw.notices.append(f"line {line}: malformed {column} address; kept only in ext")
                    if column == "origin":
                        origin = ""
        hashes = [(pair.group("nt"), "ntlm")] if pair else [(secret, None)]
        if pair and pair.group("lm") and pair.group("lm").lower() != creds.EMPTY_LM:
            hashes.append((pair.group("lm"), "lm"))
        for value, hash_type in hashes:
            rec = records.new("credential")
            records.set_field(rec, "principal", *row["public"])
            if row["realm"][0]:
                records.set_field(rec, "realm", *row["realm"])
            records.set_field(rec, "secret_hash" if hash_type else "secret", value, row["private"][1])
            if hash_type:
                records.set_field(rec, "hash_type", hash_type, row["private_type"][1])
            records.set_field(rec, "state", "found", row["private"][1])
            if origin:
                records.set_field(rec, "host_id", [f"host:{origin}"], [row["origin"][1]])
            for column, key in METADATA.items():
                if row[column][0]:
                    rec["ext"][f"metasploit_{key}"] = row[column][0]
            for column in names:
                if column not in HEADERS and row[column][0]:
                    rec["ext"][f"metasploit_{column}"] = row[column][0]
            rid = records.make_id(rec)
            if rid in held:
                records.merge(held[rid], rec)
            else:
                held[rid] = rec
    return list(held.values())
