# sql-traps

The report said no users had failed to order. Ever. The query was
`WHERE id NOT IN (SELECT user_id FROM orders)`, it had worked for a
year, and then one order landed with a NULL `user_id` -- a guest
checkout, a half-finished import, nobody remembers -- and from that
day the query returned zero rows. No error, no warning, just an
empty report and a team quietly making decisions on it. Comparing
anything to NULL gives UNKNOWN, not true, so every single user
failed the test.

That class of bug is what this tool is for. SQL rarely complains
about the mistakes that hurt. `= NULL` is never true. A `WHERE` on
the right side of a `LEFT JOIN` turns it back into an inner join.
`BETWEEN '2026-01-01' AND '2026-01-31'` on a timestamp drops most
of January 31st. `LIMIT 10` with no `ORDER BY` returns whichever
ten rows the database feels like. None of these error when you
write them. They just return something else.

sql-traps scans `.sql` files for those traps and explains, in plain
English, what will actually happen, with a stable rule id you can
grep for. Point it at files, a directory, or stdin. Standard-library
Python 3.9+, no dependencies, and it never connects to a database
or executes the SQL it scans.

It is a focused trap-finder, not a linter. If you want full SQL
linting and formatting, use [sqlfluff](https://sqlfluff.com/) -- it
is excellent, and this tool is not a replacement for it. What
sql-traps tries to do is explain a short list of wrong-rows traps
in words, for people who don't yet know why the query returned
that.

It's not on PyPI. Install it from GitHub:

```bash
pip install git+https://github.com/Doooo4love/sql-traps
sql-traps query.sql
```

Or clone it and run from the checkout:

```bash
git clone https://github.com/Doooo4love/sql-traps
cd sql-traps
python3 -m sql_traps query.sql
```

## What it looks like

There's a deliberately trap-laden set of reporting queries in
`examples/`. Checking it (output trimmed) gives:

```console
$ sql-traps examples/queries.sql
examples/queries.sql:8: warning not-in-subquery: NOT IN over a subquery: if the subquery yields even one NULL, every comparison becomes UNKNOWN and the query returns zero rows, with no error -- use NOT EXISTS, or add IS NOT NULL inside the subquery if the column can be NULL
examples/queries.sql:11: warning equals-null: '= NULL' is never true: comparing anything to NULL gives UNKNOWN, not true or false, so the row is filtered out either way -- write IS NULL instead
examples/queries.sql:15: info count-column: COUNT(email) counts only rows where email is not NULL, unlike COUNT(*) which counts rows -- if email can be NULL this quietly undercounts; use COUNT(*) for a row count, and keep COUNT(email) only if skipping NULLs is the point
examples/queries.sql:22: warning left-join-where: WHERE compares o.status, the nullable side of a LEFT JOIN: rows with no match have NULL there, the comparison is UNKNOWN, and they are filtered out -- the LEFT JOIN has quietly become an inner join. Move the condition into the ON clause if unmatched left rows should survive
...
examples/queries.sql:50: warning limit-nondeterminism: LIMIT with no ORDER BY: the database may return any rows it likes, in any order, and the set can change between runs, plans or replicas -- add an ORDER BY that defines which rows you mean
...
examples/queries.sql:63: warning join-without-on: JOIN with no ON or USING: that is a cross join, pairing every row on the left with every row on the right -- if the cross join is intended, write CROSS JOIN so it reads as a decision rather than a forgotten ON
...
sql-traps: 1 file(s), 1 error(s), 16 warning(s), 7 info
```

## Usage

```bash
sql-traps query.sql                    # one file
sql-traps a.sql b.sql                  # several
sql-traps queries/                     # a directory: *.sql, recursively
sql-traps - < query.sql                # stdin
sql-traps --format json query.sql      # machine-readable findings
```

Findings print as `file:line: severity rule-id: explanation`,
followed by a one-line summary. Exit codes: 0 if everything is
clean (info findings don't count), 1 if any warning or error trap
was found, 2 for usage problems and unreadable files. That makes it
easy to drop into CI or a pre-commit hook for a queries repo.

## What it checks

| Rule | Severity | What it catches |
| --- | --- | --- |
| `empty-in` | error | `IN ()` with an empty list: a syntax error in Postgres, MySQL and SQLite, usually generated code that didn't guard the empty case |
| `not-in-subquery` | warning | `NOT IN (SELECT ...)`: one NULL from the subquery makes every comparison UNKNOWN and the query returns zero rows; `NOT EXISTS` (or `IS NOT NULL` inside) is immune |
| `null-in-list` | warning | A literal NULL inside an `IN` / `NOT IN` list: it can never match, and in a `NOT IN` it poisons the whole predicate the same way |
| `equals-null` | warning | `= NULL`, `<> NULL`, `!= NULL`: never true, the row is filtered either way; `IS NULL` / `IS NOT NULL` is the spelling that works (MySQL's null-safe `<=>` is recognized and left alone) |
| `left-join-where` | warning | A `WHERE` comparison on the nullable side of a `LEFT JOIN`, which quietly turns it into an inner join; the `IS NULL` anti-join idiom and conditions in the `ON` clause are fine |
| `and-or-precedence` | warning | `WHERE`/`HAVING` mixing `AND` and `OR` with no parentheses: `AND` binds tighter, so `A OR B AND C` reads as `A OR (B AND C)` |
| `between-timestamp` | warning | `created_at BETWEEN '2026-01-01' AND '2026-01-31'`: on a timestamp column the upper bound is midnight at the *start* of the last day, so most of that day is excluded |
| `like-pattern` | warning / info | An unescaped `_` in a `LIKE` pattern with no `%` (`'file_name'` also matches `'filexname'`), and patterns starting with `%`, which no ordinary index can narrow |
| `group-by-bare-column` | warning | Selecting a column that is neither grouped nor aggregated: MySQL with `ONLY_FULL_GROUP_BY` off picks an arbitrary row's value, Postgres rejects it unless it is functionally dependent on the grouped key |
| `aggregate-in-where` | warning | `COUNT(*)` and friends in `WHERE`, which runs before grouping; the fix is `HAVING` (aggregates inside a subquery in `WHERE` are fine and not flagged) |
| `limit-nondeterminism` | warning / info | `LIMIT`/`TOP`/`OFFSET` with no `ORDER BY` (any rows, any order), and `ORDER BY` on a single non-key column with `LIMIT`, where ties at the cut are a coin flip |
| `join-without-on` | warning | `JOIN` with no `ON` or `USING`: a cross join in disguise; declared `CROSS JOIN` and `NATURAL JOIN` are left alone |
| `implicit-cross-join` | warning | Comma join (`FROM a, b`) with no column-to-column condition linking the tables in `WHERE` |
| `update-delete-without-where` | warning | `UPDATE`/`DELETE` with no `WHERE`: every row in the table. Upserts (`ON CONFLICT ... DO UPDATE`) and `ON DELETE CASCADE` are not flagged |
| `ambiguous-date-literal` | warning | Date literals like `'01/02/2026'` in comparisons: month-first or day-first depends on the server's locale/DateStyle settings; ISO `YYYY-MM-DD` means the same thing everywhere |
| `not-equal-any` | warning | `<> ANY (SELECT ...)`: "different from at least one row", true for almost everything; the `NOT IN` equivalent is `<> ALL` or `NOT EXISTS` |
| `count-column` | info | `COUNT(col)` counts only non-NULL values, unlike `COUNT(*)`; suppressed over a `LEFT JOIN`, where `COUNT(right.id)` is the idiom for counting matches |
| `union-dedup` | info | `UNION` without `ALL` deduplicates across branches, costing a sort/hash and quietly dropping rows; explicit `UNION DISTINCT` is left alone |
| `integer-division` | info | `COUNT(...) / COUNT(...)` and friends: Postgres, SQLite and SQL Server truncate integer division toward zero, so a ratio comes out 0 or 1 (MySQL's `/` yields a decimal; its `DIV` truncates) |
| `select-star-insert` | info | `SELECT *` feeding an `INSERT`, view or `CREATE TABLE AS`: adding or reordering a source column silently shifts values into the wrong columns |

Dialect notes, since they matter here: the NULL traps
(`not-in-subquery`, `equals-null`, `null-in-list`, `not-equal-any`)
behave the same in Postgres, MySQL and SQLite -- three-valued logic
is standard SQL. Integer division is the big split (above).
`group-by-bare-column` is an error in Postgres and in MySQL with
`ONLY_FULL_GROUP_BY` on (the default since 5.7), and a silent
arbitrary-row pick in older or relaxed MySQL. Ambiguous date
literals are a settings lottery in Postgres (`DateStyle`) and
MySQL; SQLite stores what you give it and compares as text, which
is its own quiet trap. `LIMIT` without `ORDER BY` is
nondeterministic everywhere, whatever the query plan happens to do
today.

## Limitations

Honest ones, so you know where the edges are:

- It is not a SQL parser. It masks strings, quoted identifiers and
  comments (including Postgres dollar-quoting and nested block
  comments), splits on semicolons, and reads clause structure at
  the top level of each statement and each parenthesized subquery.
  That keeps false positives low, but exotic constructs --
  procedural bodies with semicolons inside them, `CASE` expressions
  spanning clauses, dynamically built SQL -- can fool it in either
  direction.
- It has no schema. It cannot know whether a column is nullable,
  a primary key, a date or a timestamp, so some rules work from
  names and shapes: `between-timestamp` only fires on
  timestamp-looking column names (`created_at`, `*_time`, ...),
  `integer-division` only on `COUNT` ratios and integer literals,
  and `count-column` is info precisely because skipping NULLs is
  sometimes the point. A finding says "if this column can be
  NULL"; whether it can is your call.
- It is not sqlfluff and doesn't try to be. Formatting, aliasing
  style, unused CTEs, column-count mismatches in `UNION`, and most
  of static analysis are out of scope. Run sqlfluff too; seriously.
- A few deliberate silences to keep noise down: a `LEFT JOIN` whose
  `WHERE` contains a top-level `OR` is not flagged (an `OR` branch
  may rescue the NULL-extended rows, and guessing wrong is worse
  than staying quiet), comma joins involving subqueries or table
  functions are not judged, and `AND`/`OR` precedence is only
  checked in `WHERE` and `HAVING`, not in `ON` or `CASE`.
- Only `*.sql` files are picked up when scanning a directory.
  SQL embedded in application code has to be extracted first --
  or piped in through stdin.

## Development

```bash
python3 -m unittest discover -s tests -v
```

MIT licensed.
