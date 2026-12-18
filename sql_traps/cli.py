"""Scan SQL for the queries that run fine and return the wrong rows.

SQL rarely complains about the mistakes that hurt. ``x NOT IN
(SELECT y ...)`` returns zero rows the day one ``y`` is NULL.
``= NULL`` is never true. A ``WHERE`` on the right side of a
``LEFT JOIN`` quietly turns it back into an inner join. None of
these error when you write them; they just return something else.

sql-traps is a focused trap-finder for that class of bug. It is not
a SQL parser and not a sqlfluff replacement: it masks strings and
comments, splits the file into statements, and looks at clause
structure (``WHERE`` / ``GROUP BY`` / ``HAVING`` / joins) at the top
level of each statement and subquery. That is enough to catch the
traps below with few false positives, and no more. It has no schema,
so it cannot know whether a column is nullable or a primary key --
where that matters, the finding says so. Standard library only, and
it never connects to a database or executes the SQL it scans.
"""

import argparse
import json
import os
import re
import sys
from typing import Dict, List, NamedTuple, Optional, Tuple

__version__ = "0.1.0"

SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}

IDENT = r"[A-Za-z_][A-Za-z0-9_$]*"
COLREF = IDENT + r"(?:\s*\.\s*" + IDENT + r")?"

# Words that can follow a table name without being its alias.
NOT_ALIAS = {
    "where", "group", "having", "order", "limit", "offset", "union",
    "intersect", "except", "join", "left", "right", "full", "inner",
    "cross", "outer", "natural", "on", "using", "window", "fetch",
    "for", "values", "set", "returning", "into",
}

AGGREGATES = (
    "count", "sum", "avg", "min", "max", "string_agg", "group_concat",
    "array_agg", "stddev", "stddev_pop", "stddev_samp", "variance",
    "var_pop", "var_samp", "bool_and", "bool_or", "every", "json_agg",
    "jsonb_agg", "listagg",
)

# Column-name fragments that suggest a timestamp rather than a date.
TIMESTAMPY = re.compile(
    r"(?:_at|_time|_ts|_datetime|timestamp|datetime|created|updated|"
    r"modified|occurred|posted_at|event_time)$|"
    r"(?:^|_)(?:created|updated|modified)(?:_|$)", re.I)


class Finding(NamedTuple):
    file: str
    line: int
    severity: str  # "error", "warning" or "info"
    code: str
    message: str

    def __str__(self):
        return "%s:%d: %s %s: %s" % (self.file, self.line,
                                     self.severity, self.code,
                                     self.message)

    def as_dict(self):
        return {"file": self.file, "line": self.line,
                "severity": self.severity, "code": self.code,
                "message": self.message}


# ------------------------------------------------------------------
# Masking: blank out strings, quoted identifiers and comments while
# preserving length and newlines, so offsets and line numbers in the
# masked text match the original. String literal values are kept in
# a side table keyed by the offset of the opening quote, because a
# few rules (LIKE patterns, date bounds) need the actual contents.
# ------------------------------------------------------------------

_DOLLAR_QUOTE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$")


def _mask(text):
    """Return (masked_text, literals) for SQL source *text*.

    literals maps the offset of a string's opening quote to its
    unescaped value. In the masked text the quotes remain and the
    contents become spaces (newlines preserved).
    """
    out = list(text)
    literals = {}  # type: Dict[int, str]
    i = 0
    n = len(text)

    def blank(start, end, keep=()):
        for j in range(start, min(end, n)):
            if j not in keep and text[j] != "\n":
                out[j] = " "

    while i < n:
        c = text[i]
        two = text[i:i + 2]

        # Line comments: -- (MySQL wants whitespace after it) and
        # MySQL's # at the start of a word.
        if (two == "--" and (i + 2 >= n or text[i + 2] in " \t\r\n")) or \
                (c == "#" and (i == 0 or text[i - 1] in " \t\r\n;(")):
            j = text.find("\n", i)
            j = n if j == -1 else j
            blank(i, j)
            i = j
            continue

        # Block comments (Postgres nests them; track depth).
        if two == "/*":
            depth = 1
            j = i + 2
            while j < n and depth:
                if text[j:j + 2] == "/*":
                    depth += 1
                    j += 2
                elif text[j:j + 2] == "*/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            blank(i, j)
            i = j
            continue

        # Postgres dollar-quoted strings: $$...$$, $tag$...$tag$.
        if c == "$":
            m = _DOLLAR_QUOTE.match(text, i)
            if m:
                tag = m.group(0)
                end = text.find(tag, m.end())
                if end != -1:
                    literals[i] = text[m.end():end]
                    blank(i, end + len(tag),
                          keep=(i, end + len(tag) - 1))
                    # Mark it quote-like so rules see a literal here.
                    out[i] = "'"
                    out[end + len(tag) - 1] = "'"
                    i = end + len(tag)
                    continue

        # Single-quoted strings: '' is an escaped quote, and \'
        # counts too (MySQL, and Postgres E'...' strings).
        if c == "'":
            j = i + 1
            value = []
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    value.append(text[j + 1])
                    j += 2
                elif text[j] == "'":
                    if j + 1 < n and text[j + 1] == "'":
                        value.append("'")
                        j += 2
                    else:
                        j += 1
                        break
                else:
                    value.append(text[j])
                    j += 1
            literals[i] = "".join(value)
            blank(i, j, keep=(i, j - 1) if j - 1 > i else (i,))
            i = j
            continue

        # Quoted identifiers: "name", `name`, [name]. Blank the
        # contents so keywords inside them cannot fire rules.
        if c in ('"', "`"):
            j = i + 1
            while j < n:
                if text[j] == c:
                    if j + 1 < n and text[j + 1] == c:
                        j += 2
                        continue
                    j += 1
                    break
                j += 1
            blank(i, j, keep=(i, j - 1) if j - 1 > i else (i,))
            i = j
            continue
        if c == "[":
            j = text.find("]", i + 1)
            if j != -1:
                blank(i, j + 1, keep=(i, j))
                i = j + 1
                continue

        i += 1

    return "".join(out), literals


# ------------------------------------------------------------------
# Small structural helpers over masked text.
# ------------------------------------------------------------------

def _depths(text):
    """Paren depth before each character of *text*."""
    depth = []
    d = 0
    for c in text:
        depth.append(d)
        if c == "(":
            d += 1
        elif c == ")":
            d = max(0, d - 1)
    return depth


def _matching_paren(text, open_idx):
    """Index of the ')' matching text[open_idx], or len(text)."""
    d = 0
    for j in range(open_idx, len(text)):
        if text[j] == "(":
            d += 1
        elif text[j] == ")":
            d -= 1
            if d == 0:
                return j
    return len(text)


def _split_top(text, base=0):
    """Split *text* on top-level commas.

    Returns [(offset, piece), ...] with offsets relative to *base*.
    """
    pieces = []
    depth = 0
    start = 0
    for i, c in enumerate(text):
        if c == "(":
            depth += 1
        elif c == ")":
            depth = max(0, depth - 1)
        elif c == "," and depth == 0:
            pieces.append((base + start, text[start:i]))
            start = i + 1
    pieces.append((base + start, text[start:]))
    return pieces


_CLAUSE_END = (
    r"where|group\s+by|having|order\s+by|limit|offset|union|"
    r"intersect|except|window|fetch|for\s+update|for\s+share|"
    r"returning|qualify"
)


def _clause(text, keyword):
    """Top-level clause starting with *keyword* in segment *text*.

    Returns (start, body_start, body) or None. The body runs to the
    next top-level clause keyword or the end of the segment.
    """
    depth = _depths(text)
    m = None
    for cand in re.finditer(r"\b" + keyword + r"\b", text, re.I):
        if depth[cand.start()] == 0:
            m = cand
            break
    if m is None:
        return None
    end = len(text)
    for cand in re.finditer(r"\b(?:" + _CLAUSE_END + r")\b",
                            text[m.end():], re.I):
        pos = m.end() + cand.start()
        if depth[pos] == 0:
            end = pos
            break
    return m.start(), m.end(), text[m.end():end]


def _has_top(text, pattern):
    depth = _depths(text)
    return any(depth[m.start()] == 0
               for m in re.finditer(pattern, text, re.I))


class _Scanner:
    def __init__(self, text, filename):
        self.filename = filename
        self.masked, self.literals = _mask(text)
        self.findings = []  # type: List[Finding]
        self._seen = set()
        self._line_starts = [0]
        for m in re.finditer("\n", text):
            self._line_starts.append(m.end())

    def line_of(self, offset):
        lo, hi = 0, len(self._line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self._line_starts[mid] <= offset:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1

    def add(self, offset, severity, code, message):
        key = (offset, code, message)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(Finding(self.filename,
                                     self.line_of(offset),
                                     severity, code, message))

    # --------------------------------------------------------------
    # Entry point
    # --------------------------------------------------------------

    def run(self):
        for start, stmt in self._statements():
            if stmt.strip():
                self._statement_rules(start, stmt)
                for seg_start, seg in self._segments(start, stmt):
                    self._segment_rules(seg_start, seg)
        self.findings.sort(key=lambda f: (f.line,
                                          SEVERITY_RANK[f.severity],
                                          f.code))
        return self.findings

    def _statements(self):
        """(offset, text) per semicolon-separated statement."""
        parts = []
        start = 0
        for m in re.finditer(";", self.masked):
            parts.append((start, self.masked[start:m.start()]))
            start = m.end()
        parts.append((start, self.masked[start:]))
        return parts

    def _segments(self, base, stmt):
        """The statement plus each parenthesized SELECT inside it.

        Structural rules run per segment looking only at that
        segment's top level, so a subquery's WHERE/GROUP BY/LIMIT is
        judged on its own and never double-counted with the outer
        query's.
        """
        segs = [(base, stmt)]
        for m in re.finditer(r"\(", stmt):
            end = _matching_paren(stmt, m.start())
            inner = stmt[m.start() + 1:end]
            if re.search(r"\bselect\b", inner, re.I):
                segs.append((base + m.start() + 1, inner))
        return segs

    # --------------------------------------------------------------
    # Rules that look at the whole statement, at any depth.
    # --------------------------------------------------------------

    def _statement_rules(self, base, stmt):
        self._equals_null(base, stmt)
        self._in_lists(base, stmt)
        self._not_in_subquery(base, stmt)
        self._not_equal_any(base, stmt)
        self._like_patterns(base, stmt)
        self._between_timestamp(base, stmt)
        self._ambiguous_dates(base, stmt)
        self._integer_division(base, stmt)
        self._count_column(base, stmt)
        self._select_star_insert(base, stmt)
        self._update_delete(base, stmt)

    def _equals_null(self, base, stmt):
        pat = re.compile(
            r"(?<![<>=!])(==|=|<>|!=)\s*null\b|"
            r"\bnull\s*(?<![<>=!])(==|=|<>|!=)(?![=>])", re.I)
        for m in pat.finditer(stmt):
            op = m.group(1) or m.group(2)
            fix = "IS NOT NULL" if op in ("<>", "!=") else "IS NULL"
            self.add(base + m.start(), "warning", "equals-null",
                     "'%s NULL' is never true: comparing anything to "
                     "NULL gives UNKNOWN, not true or false, so the "
                     "row is filtered out either way -- write %s "
                     "instead" % (op, fix))

    def _in_lists(self, base, stmt):
        for m in re.finditer(r"\b(not\s+)?in\s*\(\s*\)", stmt, re.I):
            self.add(base + m.start(), "error", "empty-in",
                     "IN () with an empty list is a syntax error in "
                     "Postgres, MySQL and SQLite -- generated code "
                     "that can produce an empty list needs a guard "
                     "(or a false condition like 1 = 0) before it "
                     "reaches the database")
        for m in re.finditer(r"\b(not\s+)?in\s*\(([^()]*)\)",
                             stmt, re.I):
            body = m.group(2)
            if re.search(r"\bselect\b", body, re.I):
                continue
            items = [p.strip() for _, p in _split_top(body)]
            if not any(item.lower() == "null" for item in items):
                continue
            if m.group(1):
                msg = ("NOT IN list contains NULL: for any value "
                       "that matches nothing else in the list the "
                       "comparison with NULL makes the whole "
                       "predicate UNKNOWN, so those rows vanish -- "
                       "drop the NULL and handle it with IS NOT "
                       "NULL if that is what you meant")
            else:
                msg = ("IN list contains NULL: NULL never equals "
                       "anything, so that element can never match "
                       "a row -- if you meant to include NULL rows, "
                       "add an explicit OR ... IS NULL")
            self.add(base + m.start(), "warning", "null-in-list", msg)

    def _not_in_subquery(self, base, stmt):
        for m in re.finditer(r"\bnot\s+in\s*\(\s*select\b",
                             stmt, re.I):
            open_idx = stmt.index("(", m.start())
            end = _matching_paren(stmt, open_idx)
            sub = stmt[open_idx + 1:end]
            # Guards that make the trap impossible, as far as a
            # schema-less scan can tell.
            if re.search(r"\bis\s+not\s+null\b", sub, re.I):
                continue
            sel = re.match(r"\s*select\s+(?:distinct\s+)?(.+?)"
                           r"(?:\bfrom\b|$)", sub, re.I | re.S)
            if sel:
                item = sel.group(1).strip().lower()
                if item.startswith(("coalesce", "ifnull", "count",
                                    "nvl")) or item[:1] in ("'", "0",
                                                           "1", "2",
                                                           "3", "4",
                                                           "5", "6",
                                                           "7", "8",
                                                           "9"):
                    continue
            self.add(base + m.start(), "warning", "not-in-subquery",
                     "NOT IN over a subquery: if the subquery yields "
                     "even one NULL, every comparison becomes "
                     "UNKNOWN and the query returns zero rows, with "
                     "no error -- use NOT EXISTS, or add IS NOT "
                     "NULL inside the subquery if the column can "
                     "be NULL")

    def _not_equal_any(self, base, stmt):
        for m in re.finditer(r"(<>|!=)\s*any\s*\(", stmt, re.I):
            self.add(base + m.start(), "warning", "not-equal-any",
                     "'%s ANY (...)' means 'different from at least "
                     "one row in the list', which is true for "
                     "almost every value as soon as the list has "
                     "two different entries -- the NOT IN "
                     "equivalent is <> ALL, or NOT EXISTS"
                     % m.group(1))

    def _like_patterns(self, base, stmt):
        for m in re.finditer(r"\b(?:not\s+)?i?like\s+(')",
                             stmt, re.I):
            value = self.literals.get(base + m.start(1))
            if value is None:
                continue
            after = stmt[m.end():m.end() + 80]
            # The closing quote is masked-in; find where the literal
            # ends by scanning for the next quote in masked text.
            close = stmt.find("'", m.start(1) + 1)
            tail = stmt[close:close + 40] if close != -1 else after
            has_escape = bool(re.match(r"'\s*escape\b", tail, re.I))
            cleaned = value.replace("\\%", "").replace("\\_", "")
            cleaned = cleaned.replace("[%]", "").replace("[_]", "")
            if not has_escape and "_" in cleaned and \
                    "%" not in cleaned:
                self.add(base + m.start(), "warning", "like-pattern",
                         "LIKE pattern %r has an unescaped '_' and "
                         "no '%%': '_' matches any single character, "
                         "so this is not the exact match it looks "
                         "like (it would match %r too) -- escape it "
                         "as \\_ with an ESCAPE clause, or use = if "
                         "you meant equality"
                         % (value, value.replace("_", "x", 1)))
            if value.startswith("%"):
                self.add(base + m.start(), "info", "like-pattern",
                         "LIKE pattern %r starts with '%%', so no "
                         "ordinary index on the column can narrow "
                         "the search and most databases will scan "
                         "-- fine on small tables, worth a trigram "
                         "or full-text index if this runs hot"
                         % value)

    def _between_timestamp(self, base, stmt):
        pat = re.compile(
            r"\b(" + COLREF + r")\s+between\s+(')[^']*'\s+and\s+"
            r"(')[^']*'",
            re.I)
        for m in pat.finditer(stmt):
            column = m.group(1).replace(" ", "").split(".")[-1]
            if not TIMESTAMPY.search(column):
                continue
            lo = self.literals.get(base + m.start(2), "")
            hi = self.literals.get(base + m.start(3), "")
            date_only = re.compile(r"^\d{4}-\d{2}-\d{2}$")
            midnight = re.compile(
                r"^\d{4}-\d{2}-\d{2}[ t]00:00(:00)?$", re.I)
            if date_only.match(lo) and \
                    (date_only.match(hi) or midnight.match(hi)):
                self.add(base + m.start(), "warning",
                         "between-timestamp",
                         "BETWEEN '%s' AND '%s' on %s: if %s is a "
                         "timestamp, the upper bound is midnight at "
                         "the start of %s, so everything later that "
                         "day is silently excluded -- use >= '%s' "
                         "AND < the day after '%s'"
                         % (lo, hi, column, column, hi[:10], lo,
                            hi[:10]))

    def _ambiguous_dates(self, base, stmt):
        for offset, value in sorted(self.literals.items()):
            if not (base <= offset < base + len(stmt)):
                continue
            if not re.match(r"^\d{1,2}[/-]\d{1,2}[/-]\d{2,4}$",
                            value):
                continue
            before = stmt[max(0, offset - base - 60):offset - base]
            if not re.search(r"(=|<>|!=|<=|>=|<|>|\bbetween\b|"
                             r"\band\b|\bin\s*\()\s*$",
                             before.strip() + " ", re.I) and \
                    not re.search(r"(=|<>|!=|<=|>=|<|>)\s*$",
                                  before, re.I):
                # Only flag in a comparison-ish position; a bare
                # string being inserted may really be text.
                if not re.search(r"\b(between|and)\s+$", before, re.I):
                    continue
            self.add(offset, "warning", "ambiguous-date-literal",
                     "date literal '%s' is ambiguous: whether it is "
                     "month-first or day-first depends on the "
                     "database's locale/DateStyle settings, so the "
                     "same query can mean a different day on "
                     "another server -- write ISO dates "
                     "(YYYY-MM-DD) instead" % value)

    def _integer_division(self, base, stmt):
        hits = []  # (offset, text)
        for m in re.finditer(r"(?<![\d.])(\d+)\s*/\s*(\d+)(?![\d.])",
                             stmt):
            hits.append((m.start(), "%s / %s" % m.groups()))
        for m in re.finditer(
                r"\bcount\s*\([^()]*\)\s*/(?!\s*\d+\.\d)", stmt, re.I):
            hits.append((m.start(), "COUNT(...) / ..."))
        for m in re.finditer(
                r"(?<![\d.])(\d+|" + COLREF + r")\s*/\s*count\s*\(",
                stmt, re.I):
            # COUNT / COUNT is already caught by the rule above.
            if not re.match(r"count\b", m.group(1), re.I):
                hits.append((m.start(), "... / COUNT(...)"))
        for offset, what in hits:
            window = stmt[max(0, offset - 80):offset + 40]
            if re.search(r"\bcast\s*\([^)]*\bas\s+(float|double|"
                         r"decimal|numeric|real)\b", window, re.I):
                continue
            if re.search(r"\d+\.\d*\s*\*|\*\s*\d+\.\d+", window):
                continue
            self.add(base + offset, "info", "integer-division",
                     "%s: in Postgres, SQLite and SQL Server, "
                     "dividing integers truncates toward zero, so "
                     "a ratio like this comes out as 0 or 1 instead "
                     "of a fraction (MySQL's / is the exception; "
                     "its DIV truncates) -- multiply by 1.0 or cast "
                     "one side to a float/decimal first if you "
                     "wanted the fraction" % what)

    def _count_column(self, base, stmt):
        if re.search(r"\bleft\s+(?:outer\s+)?join\b", stmt, re.I):
            # COUNT(right.col) over a LEFT JOIN is the idiom for
            # counting matches (0 when there are none); not a trap.
            return
        pat = re.compile(r"\bcount\s*\(\s*(" + COLREF + r")\s*\)",
                         re.I)
        for m in pat.finditer(stmt):
            column = m.group(1).replace(" ", "")
            self.add(base + m.start(), "info", "count-column",
                     "COUNT(%s) counts only rows where %s is not "
                     "NULL, unlike COUNT(*) which counts rows -- "
                     "if %s can be NULL this quietly undercounts; "
                     "use COUNT(*) for a row count, and keep "
                     "COUNT(%s) only if skipping NULLs is the "
                     "point" % (column, column, column, column))

    def _select_star_insert(self, base, stmt):
        pat = re.compile(
            r"\b(insert\s+into\b[^;]*?|create\s+(?:or\s+replace\s+)?"
            r"(?:view|table)\b[^;]*?\bas\s+)"
            r"select\s+(?:distinct\s+)?(?:(" + IDENT + r")\s*\.\s*)?"
            r"\*", re.I | re.S)
        for m in pat.finditer(stmt):
            star = stmt.index("*", m.start())
            self.add(base + star, "info", "select-star-insert",
                     "SELECT * feeding an INSERT or a view: the "
                     "column list is whatever the source table "
                     "happens to have today, so adding or reordering "
                     "a column there silently shifts values into "
                     "the wrong columns here (or breaks the view) "
                     "-- name the columns explicitly")

    def _update_delete(self, base, stmt):
        depth = _depths(stmt)
        has_where = any(depth[m.start()] == 0 for m in
                        re.finditer(r"\bwhere\b", stmt, re.I))
        if has_where:
            return
        if re.search(r"\bmerge\b", stmt, re.I):
            return
        upd = re.search(
            r"(?:^|;|\bbegin\b|\bthen\b)\s*(update)\s+(" + COLREF +
            r")|\b(update)\s+(" + COLREF + r")\s+(?:as\s+" + IDENT +
            r"\s+)?(?:set|from|join|left|right|inner)\b",
            stmt, re.I)
        if upd and not re.search(r"\bdo\s+$",
                                 stmt[max(0, upd.start() - 4):
                                      upd.start()], re.I):
            table = (upd.group(2) or upd.group(4) or "").replace(
                " ", "")
            kw = 1 if upd.group(1) else 3
            self.add(base + upd.start(kw), "warning",
                     "update-delete-without-where",
                     "UPDATE %s with no WHERE updates every row in "
                     "the table -- if that is really the intent, a "
                     "comment saying so saves the next reader (and "
                     "you, at 2 a.m.) from wondering" % table)
            return
        dele = re.search(
            r"\bdelete\s+(?:from\s+(" + COLREF + r")|(" + IDENT +
            r")\s+from\b)", stmt, re.I)
        if dele:
            table = (dele.group(1) or dele.group(2) or "").replace(
                " ", "")
            self.add(base + dele.start(), "warning",
                     "update-delete-without-where",
                     "DELETE FROM %s with no WHERE deletes every "
                     "row in the table -- if that is really the "
                     "intent, TRUNCATE says it more clearly (and "
                     "usually faster); otherwise this is the "
                     "classic missing-WHERE accident" % table)

    # --------------------------------------------------------------
    # Rules over one query segment's top-level clauses.
    # --------------------------------------------------------------

    def _segment_rules(self, base, seg):
        self._and_or(base, seg)
        self._aggregate_in_where(base, seg)
        self._left_join_where(base, seg)
        self._join_without_on(base, seg)
        self._implicit_cross_join(base, seg)
        self._group_by_bare(base, seg)
        self._union_dedup(base, seg)
        self._limit(base, seg)

    def _and_or(self, base, seg):
        for keyword in ("where", "having"):
            found = _clause(seg, keyword)
            if not found:
                continue
            start, body_start, body = found
            depth = _depths(body)
            ops = []
            between_pending = False
            for m in re.finditer(r"\b(between|and|or)\b", body, re.I):
                if depth[m.start()] != 0:
                    continue
                word = m.group(1).lower()
                if word == "between":
                    between_pending = True
                elif word == "and" and between_pending:
                    between_pending = False  # BETWEEN's own AND
                else:
                    ops.append((word, body_start + m.start()))
            kinds = {word for word, _ in ops}
            if kinds == {"and", "or"}:
                or_offset = next(o for w, o in ops if w == "or")
                self.add(base + or_offset, "warning",
                         "and-or-precedence",
                         "this %s mixes AND and OR with no "
                         "parentheses: AND binds tighter, so it "
                         "reads as A OR (B AND C), which is often "
                         "not the grouping meant -- parenthesize "
                         "the grouping you actually want"
                         % keyword.upper())

    def _aggregate_in_where(self, base, seg):
        found = _clause(seg, "where")
        if not found:
            return
        _, body_start, body = found
        depth = _depths(body)
        pat = re.compile(r"\b(" + "|".join(AGGREGATES) + r")\s*\(",
                         re.I)
        for m in pat.finditer(body):
            if depth[m.start()] != 0:
                continue  # inside a subquery: legitimate
            self.add(base + body_start + m.start(), "warning",
                     "aggregate-in-where",
                     "%s(...) in the WHERE clause: WHERE runs "
                     "before grouping, so aggregates do not exist "
                     "yet -- most databases reject this outright, "
                     "and the fix is HAVING (or a subquery/CTE if "
                     "you need the aggregate per row)"
                     % m.group(1).upper())
            return

    def _join_aliases(self, seg):
        """[(offset, end, kind, alias)] for top-level JOINs in *seg*."""
        depth = _depths(seg)
        joins = []
        pat = re.compile(
            r"\b(cross\s+|natural\s+(?:left\s+|right\s+|full\s+)?"
            r"(?:outer\s+)?|left\s+(?:outer\s+)?|right\s+"
            r"(?:outer\s+)?|full\s+(?:outer\s+)?|inner\s+)?join\b",
            re.I)
        for m in pat.finditer(seg):
            if depth[m.start()] != 0:
                continue
            kind = re.sub(r"\s+", " ", (m.group(1) or "")).strip(
                ).lower()
            pos = m.end()
            while pos < len(seg) and seg[pos].isspace():
                pos += 1
            alias = None
            if pos < len(seg) and seg[pos] == "(":
                # Derived table: alias, if any, follows the parens.
                pos = _matching_paren(seg, pos) + 1
            else:
                table = re.match(COLREF, seg[pos:], re.I)
                if not table:
                    joins.append((m.start(), pos, kind, None))
                    continue
                alias = table.group(0).replace(" ", "").split(
                    ".")[-1]
                pos += table.end()
                # Table function: skip its argument list.
                probe = pos
                while probe < len(seg) and seg[probe].isspace():
                    probe += 1
                if probe < len(seg) and seg[probe] == "(":
                    pos = _matching_paren(seg, probe) + 1
                    alias = None
            named = re.match(r"\s+(?:as\s+)?(" + IDENT + r")\b",
                             seg[pos:], re.I)
            if named and named.group(1).lower() not in NOT_ALIAS:
                alias = named.group(1)
                pos += named.end()
            joins.append((m.start(), pos, kind, alias))
        return joins

    def _left_join_where(self, base, seg):
        left = [j for j in self._join_aliases(seg)
                if j[2].startswith("left") and j[3]]
        if not left:
            return
        found = _clause(seg, "where")
        if not found:
            return
        _, body_start, body = found
        if _has_top(body, r"\bor\b"):
            # An OR branch may still rescue NULL-extended rows;
            # too easy to misjudge, so stay quiet.
            return
        for _, _, _, alias in left:
            pat = re.compile(
                r"\b" + re.escape(alias) + r"\s*\.\s*(" + IDENT +
                r")\s*(=|<>|!=|<=|>=|<|>|is\s+not\s+null\b|"
                r"in\s*\(|like\b|between\b)", re.I)
            pat_rev = re.compile(
                r"(=|<>|!=|<=|>=|<|>)\s*" + re.escape(alias) +
                r"\s*\.\s*(" + IDENT + r")\b", re.I)
            m = pat.search(body) or pat_rev.search(body)
            if m:
                column = m.group(1) if m.re is pat else m.group(2)
                self.add(base + body_start + m.start(), "warning",
                         "left-join-where",
                         "WHERE compares %s.%s, the nullable side "
                         "of a LEFT JOIN: rows with no match have "
                         "NULL there, the comparison is UNKNOWN, "
                         "and they are filtered out -- the LEFT "
                         "JOIN has quietly become an inner join. "
                         "Move the condition into the ON clause if "
                         "unmatched left rows should survive"
                         % (alias, column))

    def _join_without_on(self, base, seg):
        depth = _depths(seg)
        joins = self._join_aliases(seg)
        for idx, (start, end, kind, alias) in enumerate(joins):
            if kind.startswith(("cross", "natural")):
                continue  # declared intent
            span_end = len(seg)
            if idx + 1 < len(joins):
                span_end = joins[idx + 1][0]
            for cand in re.finditer(
                    r"\b(where|group\s+by|having|order\s+by|limit|"
                    r"union|window)\b", seg[end:span_end], re.I):
                if depth[end + cand.start()] == 0:
                    span_end = end + cand.start()
                    break
            span = seg[end:span_end]
            if _has_top(span, r"\b(on|using)\b"):
                continue
            self.add(base + start, "warning", "join-without-on",
                     "JOIN with no ON or USING: that is a cross "
                     "join, pairing every row on the left with "
                     "every row on the right -- if the cross join "
                     "is intended, write CROSS JOIN so it reads "
                     "as a decision rather than a forgotten ON")

    def _implicit_cross_join(self, base, seg):
        if _has_top(seg, r"\bjoin\b"):
            return
        found = _clause(seg, "from")
        if not found:
            return
        _, body_start, body = found
        items = [(o, p) for o, p in _split_top(body, body_start)
                 if p.strip()]
        if len(items) < 2:
            return
        for _, piece in items:
            stripped = piece.strip()
            # Table functions / subqueries / VALUES can be
            # correlated on purpose; only judge plain table lists.
            if "(" in stripped or not re.match(
                    r"^" + COLREF + r"(\s+(as\s+)?" + IDENT + r")?$",
                    stripped, re.I):
                return
        where = _clause(seg, "where")
        if where:
            _, _, wbody = where
            # Any column = column equality counts as a join
            # condition, qualified or not (schema-less caution).
            if re.search(r"\b" + COLREF + r"\s*=\s*" + COLREF +
                         r"\b", wbody, re.I) and not re.search(
                             r"\b\w+\s*=\s*(true|false|null)\b",
                             wbody, re.I):
                # ...unless the equality is a column to itself or
                # to a keyword; the regex above is deliberately
                # generous, so double-check both sides differ.
                eq = re.search(r"\b(" + COLREF + r")\s*=\s*(" +
                               COLREF + r")\b", wbody, re.I)
                if eq and eq.group(1).replace(" ", "").lower() != \
                        eq.group(2).replace(" ", "").lower():
                    return
        names = ", ".join(p.strip().split()[0] for _, p in items)
        self.add(base + items[1][0], "warning",
                 "implicit-cross-join",
                 "comma join of %s with no join condition linking "
                 "them in WHERE: that pairs every row of one with "
                 "every row of the other (a cross join), which "
                 "explodes row counts and duplicates aggregates "
                 "-- add the linking condition, or write CROSS "
                 "JOIN if the pairing is the point" % names)

    def _group_by_bare(self, base, seg):
        group = _clause(seg, "group\\s+by")
        if not group:
            return
        sel = re.search(r"\bselect\b", seg, re.I)
        if not sel or _depths(seg)[sel.start()] != 0:
            return
        from_clause = _clause(seg, "from")
        list_end = from_clause[0] if from_clause else group[0]
        select_list = seg[sel.end():list_end]
        list_base = sel.end()
        distinct = re.match(r"\s*(distinct|all)\b", select_list,
                            re.I)
        if distinct:
            select_list = select_list[distinct.end():]
            list_base += distinct.end()
        group_items = [p.strip().lower()
                       for _, p in _split_top(group[2])]
        ordinals = {int(p) for p in group_items if p.isdigit()}
        group_text = group[2].lower()
        bare = []
        first_offset = None
        items = [(o, p) for o, p in
                 _split_top(select_list, list_base) if p.strip()]
        for idx, (offset, piece) in enumerate(items, start=1):
            core = piece.strip()
            core = re.sub(r"\s+as\s+" + IDENT + r"$", "", core,
                          flags=re.I)
            core = re.sub(r"^(" + COLREF + r")\s+" + IDENT + r"$",
                          r"\1", core, flags=re.I)
            if not re.fullmatch(COLREF, core, re.I):
                continue
            normalized = core.replace(" ", "").lower()
            last = normalized.split(".")[-1]
            if idx in ordinals:
                continue
            if normalized in group_items or last in group_items:
                continue
            if re.search(r"\b" + re.escape(last) + r"\b",
                         group_text):
                continue  # appears in a GROUP BY expression
            bare.append(core.replace(" ", ""))
            if first_offset is None:
                first_offset = offset
        if bare:
            self.add(base + (first_offset or sel.start()),
                     "warning", "group-by-bare-column",
                     "SELECT lists %s but GROUP BY does not: with "
                     "ONLY_FULL_GROUP_BY off, MySQL picks an "
                     "arbitrary row's value for it, and Postgres "
                     "rejects it unless it is functionally "
                     "dependent on the grouped key -- group by it, "
                     "aggregate it (MIN/MAX/ANY_VALUE), or drop it"
                     % ", ".join(bare))

    def _union_dedup(self, base, seg):
        depth = _depths(seg)
        for m in re.finditer(r"\bunion\b(?!\s+(all|distinct)\b)",
                             seg, re.I):
            if depth[m.start()] != 0:
                continue
            self.add(base + m.start(), "info", "union-dedup",
                     "UNION without ALL removes duplicate rows "
                     "across the branches, which costs a sort/hash "
                     "and can quietly drop rows you meant to keep "
                     "-- use UNION ALL if duplicates are impossible "
                     "or wanted, and keep plain UNION only when "
                     "the dedup is the point")

    def _limit(self, base, seg):
        depth = _depths(seg)
        limit = None
        for m in re.finditer(r"\blimit\b(?!\s+all\b)", seg, re.I):
            if depth[m.start()] == 0:
                limit = m
                break
        top = re.search(r"\bselect\s+(?:distinct\s+)?top\s+\d+",
                        seg, re.I)
        fetch = None
        for m in re.finditer(r"\bfetch\s+(?:first|next)\b", seg,
                             re.I):
            if depth[m.start()] == 0:
                fetch = m
                break
        offset_only = None
        if limit is None and fetch is None and top is None:
            for m in re.finditer(r"\boffset\b", seg, re.I):
                if depth[m.start()] == 0:
                    offset_only = m
                    break
        marker = limit or fetch or top or offset_only
        if marker is None:
            return
        order = _clause(seg, "order\\s+by")
        if order is None:
            what = ("OFFSET" if offset_only is not None else
                    "TOP" if top is not None and limit is None
                    else "LIMIT")
            self.add(base + marker.start(), "warning",
                     "limit-nondeterminism",
                     "%s with no ORDER BY: the database may return "
                     "any rows it likes, in any order, and the set "
                     "can change between runs, plans or replicas "
                     "-- add an ORDER BY that defines which rows "
                     "you mean" % what)
            return
        if offset_only is not None:
            return
        order_items = [p.strip() for _, p in _split_top(order[2])
                       if p.strip()]
        # The ORDER BY body may run into LIMIT; _clause stops
        # there, but strip a trailing limit-ish tail defensively.
        if len(order_items) != 1:
            return
        item = re.sub(r"\s+(asc|desc)(\s+nulls\s+(first|last))?$",
                      "", order_items[0], flags=re.I).strip()
        last = item.replace(" ", "").split(".")[-1].lower()
        if last == "id" or last.endswith("_id") or \
                last in ("pk", "uuid", "guid"):
            return
        self.add(base + marker.start(), "info",
                 "limit-nondeterminism",
                 "ORDER BY %s with LIMIT: rows that tie on %s can "
                 "come back in any order, so which tied rows make "
                 "the cut (and what page 2 shows) is not stable "
                 "-- add a unique tiebreaker, usually the primary "
                 "key, as a second ORDER BY term"
                 % (item, item))


def scan_text(text, filename="<stdin>"):
    """Scan SQL source *text* and return a list of Finding."""
    return _Scanner(text, filename).run()


def scan_file(path):
    """Read and scan one file. Raises OSError if unreadable."""
    with open(path, "rb") as fh:
        raw = fh.read()
    return scan_text(raw.decode("utf-8", errors="replace"),
                     filename=path)


def _collect_paths(paths):
    """Expand directories to their *.sql files, recursively."""
    files = []
    errors = []
    for path in paths:
        if path == "-":
            files.append(path)
        elif os.path.isdir(path):
            found = []
            for root, dirs, names in os.walk(path):
                dirs.sort()
                for name in sorted(names):
                    if name.endswith(".sql"):
                        found.append(os.path.join(root, name))
            if not found:
                errors.append("sql-traps: no *.sql files under %s"
                              % path)
            files.extend(found)
        elif os.path.isfile(path):
            files.append(path)
        else:
            errors.append("sql-traps: %s: no such file or directory"
                          % path)
    return files, errors


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="sql-traps",
        description="Scan SQL for the queries that parse and run "
                    "fine but quietly return the wrong rows: NOT "
                    "IN over a nullable subquery, = NULL, a WHERE "
                    "that turns a LEFT JOIN inner, LIMIT with no "
                    "ORDER BY. Exit code: 0 clean (info findings "
                    "don't count), 1 findings, 2 usage problems or "
                    "unreadable files.")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="SQL files to scan; a directory is "
                             "scanned recursively for *.sql, and - "
                             "reads standard input")
    parser.add_argument("--format", choices=("text", "json"),
                        default="text", help="output format")
    parser.add_argument("--version", action="version",
                        version="sql-traps " + __version__)
    args = parser.parse_args(argv)
    if not args.paths:
        parser.error("give at least one SQL file, directory, or - "
                     "for stdin")

    files, errors = _collect_paths(args.paths)
    for message in errors:
        print(message, file=sys.stderr)
    unreadable = bool(errors)

    all_findings = []
    scanned = 0
    for path in files:
        try:
            if path == "-":
                found = scan_text(sys.stdin.read(),
                                  filename="<stdin>")
            else:
                found = scan_file(path)
        except OSError as exc:
            print("sql-traps: %s: %s" % (path, exc.strerror or exc),
                  file=sys.stderr)
            unreadable = True
            continue
        scanned += 1
        all_findings.extend(found)

    counts = {"error": 0, "warning": 0, "info": 0}
    for finding in all_findings:
        counts[finding.severity] += 1

    if args.format == "json":
        print(json.dumps({
            "files": scanned,
            "findings": [f.as_dict() for f in all_findings],
            "summary": counts,
        }, indent=2))
    else:
        for finding in all_findings:
            print(finding)
        print("sql-traps: %d file(s), %d error(s), %d warning(s), "
              "%d info" % (scanned, counts["error"],
                           counts["warning"], counts["info"]))

    if unreadable:
        return 2
    if counts["error"] or counts["warning"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
