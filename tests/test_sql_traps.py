import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sql_traps import main, scan_text  # noqa: E402


def codes(source):
    return [f.code for f in scan_text(source)]


def run_cli(argv, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        if stdin_text is None:
            rc = main(argv)
        else:
            with mock.patch.object(sys, "stdin",
                                   io.StringIO(stdin_text)):
                rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


class NotInSubquery(unittest.TestCase):
    def test_flagged(self):
        self.assertIn("not-in-subquery", codes(
            "SELECT * FROM users WHERE id NOT IN "
            "(SELECT user_id FROM orders);"))

    def test_is_not_null_guard_ok(self):
        self.assertNotIn("not-in-subquery", codes(
            "SELECT * FROM users WHERE id NOT IN (SELECT user_id "
            "FROM orders WHERE user_id IS NOT NULL);"))

    def test_coalesce_ok(self):
        self.assertNotIn("not-in-subquery", codes(
            "SELECT * FROM users WHERE id NOT IN "
            "(SELECT COALESCE(user_id, -1) FROM orders);"))

    def test_not_exists_ok(self):
        self.assertNotIn("not-in-subquery", codes(
            "SELECT * FROM users u WHERE NOT EXISTS "
            "(SELECT 1 FROM orders o WHERE o.user_id = u.id);"))

    def test_plain_in_subquery_ok(self):
        self.assertNotIn("not-in-subquery", codes(
            "SELECT * FROM users WHERE id IN "
            "(SELECT user_id FROM orders);"))


class NullComparisons(unittest.TestCase):
    def test_equals_null(self):
        self.assertIn("equals-null",
                      codes("SELECT * FROM t WHERE x = NULL;"))

    def test_not_equals_null(self):
        self.assertIn("equals-null",
                      codes("SELECT * FROM t WHERE x <> NULL;"))
        self.assertIn("equals-null",
                      codes("SELECT * FROM t WHERE x != NULL;"))

    def test_null_on_left(self):
        self.assertIn("equals-null",
                      codes("SELECT * FROM t WHERE NULL = x;"))

    def test_is_null_ok(self):
        self.assertNotIn("equals-null",
                         codes("SELECT * FROM t WHERE x IS NULL;"))
        self.assertNotIn("equals-null", codes(
            "SELECT * FROM t WHERE x IS NOT NULL;"))

    def test_null_safe_equality_ok(self):
        # MySQL's <=> is the null-safe operator; not a trap.
        self.assertNotIn("equals-null",
                         codes("SELECT * FROM t WHERE x <=> NULL;"))

    def test_case_when_equals_null(self):
        self.assertIn("equals-null", codes(
            "SELECT CASE WHEN x = NULL THEN 1 ELSE 0 END FROM t;"))

    def test_null_in_in_list(self):
        self.assertIn("null-in-list",
                      codes("SELECT * FROM t WHERE x IN (1, NULL);"))

    def test_null_in_not_in_list(self):
        self.assertIn("null-in-list", codes(
            "SELECT * FROM t WHERE x NOT IN (1, NULL);"))

    def test_plain_in_list_ok(self):
        self.assertNotIn("null-in-list",
                         codes("SELECT * FROM t WHERE x IN (1, 2);"))

    def test_empty_in_is_error(self):
        found = scan_text("SELECT * FROM t WHERE x IN ();")
        self.assertEqual([f.severity for f in found
                          if f.code == "empty-in"], ["error"])


class CountColumn(unittest.TestCase):
    def test_flagged_info(self):
        found = scan_text("SELECT COUNT(email) FROM users;")
        self.assertEqual([(f.severity, f.code) for f in found],
                         [("info", "count-column")])

    def test_count_star_ok(self):
        self.assertNotIn("count-column",
                         codes("SELECT COUNT(*) FROM users;"))

    def test_count_distinct_ok(self):
        self.assertNotIn("count-column", codes(
            "SELECT COUNT(DISTINCT email) FROM users;"))

    def test_count_one_ok(self):
        self.assertNotIn("count-column",
                         codes("SELECT COUNT(1) FROM users;"))

    def test_left_join_idiom_ok(self):
        self.assertNotIn("count-column", codes(
            "SELECT a.id, COUNT(b.id) FROM a "
            "LEFT JOIN b ON b.a_id = a.id GROUP BY a.id;"))


class LeftJoinWhere(unittest.TestCase):
    def test_flagged(self):
        self.assertIn("left-join-where", codes(
            "SELECT * FROM a LEFT JOIN b ON b.a_id = a.id "
            "WHERE b.status = 1;"))

    def test_alias_flagged(self):
        self.assertIn("left-join-where", codes(
            "SELECT * FROM customers c LEFT JOIN orders o "
            "ON o.customer_id = c.id WHERE o.total > 10;"))

    def test_is_null_anti_join_ok(self):
        self.assertNotIn("left-join-where", codes(
            "SELECT * FROM a LEFT JOIN b ON b.a_id = a.id "
            "WHERE b.id IS NULL;"))

    def test_condition_in_on_ok(self):
        self.assertNotIn("left-join-where", codes(
            "SELECT * FROM a LEFT JOIN b ON b.a_id = a.id "
            "AND b.status = 1;"))

    def test_is_not_null_flagged(self):
        self.assertIn("left-join-where", codes(
            "SELECT * FROM a LEFT JOIN b ON b.a_id = a.id "
            "WHERE b.id IS NOT NULL;"))

    def test_or_branch_not_flagged(self):
        self.assertNotIn("left-join-where", codes(
            "SELECT * FROM a LEFT JOIN b ON b.a_id = a.id "
            "WHERE b.status = 1 OR a.vip = 1;"))

    def test_inner_join_where_ok(self):
        self.assertNotIn("left-join-where", codes(
            "SELECT * FROM a JOIN b ON b.a_id = a.id "
            "WHERE b.status = 1;"))

    def test_derived_table_alias(self):
        self.assertIn("left-join-where", codes(
            "SELECT * FROM a LEFT JOIN (SELECT id, status FROM b) x "
            "ON x.id = a.id WHERE x.status = 1;"))


class AndOrPrecedence(unittest.TestCase):
    def test_flagged(self):
        self.assertIn("and-or-precedence", codes(
            "SELECT * FROM t WHERE a = 1 OR b = 2 AND c = 3;"))

    def test_parenthesized_ok(self):
        self.assertNotIn("and-or-precedence", codes(
            "SELECT * FROM t WHERE (a = 1 OR b = 2) AND c = 3;"))

    def test_only_and_ok(self):
        self.assertNotIn("and-or-precedence", codes(
            "SELECT * FROM t WHERE a = 1 AND b = 2;"))

    def test_between_and_not_boolean(self):
        self.assertNotIn("and-or-precedence", codes(
            "SELECT * FROM t WHERE x BETWEEN 1 AND 5 OR y = 2;"))

    def test_having_flagged(self):
        self.assertIn("and-or-precedence", codes(
            "SELECT dept FROM t GROUP BY dept "
            "HAVING COUNT(*) > 5 OR SUM(x) > 1 AND MAX(y) < 2;"))


class BetweenTimestamp(unittest.TestCase):
    def test_flagged(self):
        self.assertIn("between-timestamp", codes(
            "SELECT * FROM t WHERE created_at "
            "BETWEEN '2026-01-01' AND '2026-01-31';"))

    def test_date_column_ok(self):
        self.assertNotIn("between-timestamp", codes(
            "SELECT * FROM t WHERE order_date "
            "BETWEEN '2026-01-01' AND '2026-01-31';"))

    def test_datetime_bounds_ok(self):
        self.assertNotIn("between-timestamp", codes(
            "SELECT * FROM t WHERE created_at "
            "BETWEEN '2026-01-01 00:00:00' "
            "AND '2026-01-31 23:59:59';"))

    def test_numeric_between_ok(self):
        self.assertNotIn("between-timestamp", codes(
            "SELECT * FROM t WHERE created_at BETWEEN 1 AND 5;"))


class LikePattern(unittest.TestCase):
    def test_leading_wildcard_info(self):
        found = scan_text("SELECT * FROM t WHERE name LIKE '%bob';")
        self.assertIn(("info", "like-pattern"),
                      [(f.severity, f.code) for f in found])

    def test_underscore_warning(self):
        found = scan_text(
            "SELECT * FROM t WHERE code LIKE 'file_name';")
        self.assertIn(("warning", "like-pattern"),
                      [(f.severity, f.code) for f in found])

    def test_prefix_search_ok(self):
        self.assertNotIn("like-pattern",
                         codes("SELECT * FROM t WHERE name LIKE 'bob%';"))

    def test_escaped_underscore_ok(self):
        self.assertNotIn("like-pattern", codes(
            r"SELECT * FROM t WHERE code LIKE 'file\_name' "
            r"ESCAPE '\';"))

    def test_underscore_with_percent_ok(self):
        self.assertNotIn("like-pattern", codes(
            "SELECT * FROM t WHERE code LIKE 'x_tmp%';"))


class GroupBy(unittest.TestCase):
    def test_bare_column_flagged(self):
        self.assertIn("group-by-bare-column", codes(
            "SELECT dept, name, COUNT(*) FROM emp GROUP BY dept;"))

    def test_grouped_ok(self):
        self.assertNotIn("group-by-bare-column", codes(
            "SELECT dept, name FROM emp GROUP BY dept, name;"))

    def test_aggregate_ok(self):
        self.assertNotIn("group-by-bare-column", codes(
            "SELECT dept, MAX(name) FROM emp GROUP BY dept;"))

    def test_ordinal_ok(self):
        self.assertNotIn("group-by-bare-column", codes(
            "SELECT dept, COUNT(*) FROM emp GROUP BY 1;"))

    def test_alias_ok(self):
        self.assertNotIn("group-by-bare-column", codes(
            "SELECT dept AS d, COUNT(*) AS n FROM emp GROUP BY dept;"))

    def test_no_group_by_ok(self):
        self.assertNotIn("group-by-bare-column",
                         codes("SELECT dept, name FROM emp;"))


class AggregateInWhere(unittest.TestCase):
    def test_flagged(self):
        self.assertIn("aggregate-in-where", codes(
            "SELECT dept FROM emp WHERE COUNT(*) > 5 "
            "GROUP BY dept;"))

    def test_having_ok(self):
        self.assertNotIn("aggregate-in-where", codes(
            "SELECT dept FROM emp GROUP BY dept "
            "HAVING COUNT(*) > 5;"))

    def test_subquery_aggregate_ok(self):
        self.assertNotIn("aggregate-in-where", codes(
            "SELECT * FROM t WHERE x > (SELECT AVG(y) FROM u);"))


class UnionAndLimit(unittest.TestCase):
    def test_union_flagged_info(self):
        found = scan_text("SELECT a FROM t UNION SELECT a FROM u;")
        self.assertIn(("info", "union-dedup"),
                      [(f.severity, f.code) for f in found])

    def test_union_all_ok(self):
        self.assertNotIn("union-dedup", codes(
            "SELECT a FROM t UNION ALL SELECT a FROM u;"))

    def test_union_distinct_explicit_ok(self):
        self.assertNotIn("union-dedup", codes(
            "SELECT a FROM t UNION DISTINCT SELECT a FROM u;"))

    def test_limit_without_order_by(self):
        found = scan_text("SELECT * FROM t LIMIT 10;")
        self.assertIn(("warning", "limit-nondeterminism"),
                      [(f.severity, f.code) for f in found])

    def test_limit_order_by_id_ok(self):
        self.assertNotIn("limit-nondeterminism", codes(
            "SELECT * FROM t ORDER BY id LIMIT 10;"))

    def test_limit_no_tiebreaker_info(self):
        found = scan_text(
            "SELECT * FROM t ORDER BY created_at LIMIT 10;")
        self.assertIn(("info", "limit-nondeterminism"),
                      [(f.severity, f.code) for f in found])

    def test_limit_with_tiebreaker_ok(self):
        self.assertNotIn("limit-nondeterminism", codes(
            "SELECT * FROM t ORDER BY created_at, id LIMIT 10;"))

    def test_subquery_limit_judged_alone(self):
        self.assertIn("limit-nondeterminism", codes(
            "SELECT * FROM (SELECT * FROM t LIMIT 5) x "
            "ORDER BY x.id;"))

    def test_no_limit_ok(self):
        self.assertNotIn("limit-nondeterminism",
                         codes("SELECT * FROM t ORDER BY created_at;"))


class IntegerDivision(unittest.TestCase):
    def test_count_ratio_flagged(self):
        self.assertIn("integer-division", codes(
            "SELECT COUNT(converted_at) / COUNT(*) FROM signups;"))

    def test_int_literals_flagged(self):
        self.assertIn("integer-division",
                      codes("SELECT 1 / 2 FROM t;"))

    def test_float_multiplier_ok(self):
        self.assertNotIn("integer-division", codes(
            "SELECT 1.0 * COUNT(*) / COUNT(id) FROM t;"))

    def test_unknown_columns_ok(self):
        # Column types are unknowable without a schema.
        self.assertNotIn("integer-division",
                         codes("SELECT price / qty FROM t;"))

    def test_decimal_literal_ok(self):
        self.assertNotIn("integer-division",
                         codes("SELECT COUNT(*) / 100.0 FROM t;"))


class Joins(unittest.TestCase):
    def test_join_without_on(self):
        self.assertIn("join-without-on",
                      codes("SELECT * FROM a JOIN b;"))

    def test_join_with_on_ok(self):
        self.assertNotIn("join-without-on", codes(
            "SELECT * FROM a JOIN b ON b.a_id = a.id;"))

    def test_join_using_ok(self):
        self.assertNotIn("join-without-on",
                         codes("SELECT * FROM a JOIN b USING (id);"))

    def test_cross_join_declared_ok(self):
        self.assertNotIn("join-without-on",
                         codes("SELECT * FROM a CROSS JOIN b;"))

    def test_natural_join_ok(self):
        self.assertNotIn("join-without-on",
                         codes("SELECT * FROM a NATURAL JOIN b;"))

    def test_second_join_missing_on(self):
        self.assertIn("join-without-on", codes(
            "SELECT * FROM a JOIN b ON b.a_id = a.id JOIN c "
            "WHERE a.id = 1;"))

    def test_implicit_cross_join(self):
        self.assertIn("implicit-cross-join",
                      codes("SELECT * FROM a, b;"))

    def test_implicit_with_condition_ok(self):
        self.assertNotIn("implicit-cross-join", codes(
            "SELECT * FROM a, b WHERE b.a_id = a.id;"))

    def test_implicit_unrelated_where_flagged(self):
        self.assertIn("implicit-cross-join", codes(
            "SELECT * FROM a, b WHERE a.id = 1 AND b.id = 2;"))

    def test_single_table_ok(self):
        self.assertNotIn("implicit-cross-join",
                         codes("SELECT * FROM a WHERE a.id = 1;"))


class Writes(unittest.TestCase):
    def test_insert_select_star(self):
        self.assertIn("select-star-insert", codes(
            "INSERT INTO archive SELECT * FROM orders;"))

    def test_create_view_star(self):
        self.assertIn("select-star-insert", codes(
            "CREATE VIEW v AS SELECT * FROM orders;"))

    def test_insert_named_columns_ok(self):
        self.assertNotIn("select-star-insert", codes(
            "INSERT INTO archive (id) SELECT id FROM orders;"))

    def test_plain_select_star_ok(self):
        self.assertNotIn("select-star-insert",
                         codes("SELECT * FROM orders;"))

    def test_update_without_where(self):
        self.assertIn("update-delete-without-where",
                      codes("UPDATE users SET active = 0;"))

    def test_update_with_where_ok(self):
        self.assertNotIn("update-delete-without-where",
                         codes("UPDATE users SET active = 0 "
                               "WHERE id = 1;"))

    def test_delete_without_where(self):
        self.assertIn("update-delete-without-where",
                      codes("DELETE FROM sessions;"))

    def test_delete_with_where_ok(self):
        self.assertNotIn("update-delete-without-where",
                         codes("DELETE FROM sessions WHERE id = 1;"))

    def test_upsert_not_flagged(self):
        self.assertNotIn("update-delete-without-where", codes(
            "INSERT INTO t (id) VALUES (1) "
            "ON CONFLICT (id) DO UPDATE SET id = 2;"))

    def test_on_delete_cascade_ok(self):
        self.assertNotIn("update-delete-without-where", codes(
            "CREATE TABLE t (id INT REFERENCES u (id) "
            "ON DELETE CASCADE);"))


class DatesAndAny(unittest.TestCase):
    def test_ambiguous_date_flagged(self):
        self.assertIn("ambiguous-date-literal", codes(
            "SELECT * FROM t WHERE d = '01/02/2026';"))

    def test_iso_date_ok(self):
        self.assertNotIn("ambiguous-date-literal", codes(
            "SELECT * FROM t WHERE d = '2026-01-02';"))

    def test_ambiguous_string_insert_ok(self):
        self.assertNotIn("ambiguous-date-literal", codes(
            "INSERT INTO t VALUES ('01/02/2026');"))

    def test_not_equal_any_flagged(self):
        self.assertIn("not-equal-any", codes(
            "SELECT * FROM t WHERE x <> ANY "
            "(SELECT y FROM u);"))

    def test_not_equal_all_ok(self):
        self.assertNotIn("not-equal-any", codes(
            "SELECT * FROM t WHERE x <> ALL "
            "(SELECT y FROM u);"))

    def test_less_than_any_ok(self):
        self.assertNotIn("not-equal-any", codes(
            "SELECT * FROM t WHERE x < ANY (SELECT y FROM u);"))


class Masking(unittest.TestCase):
    def test_string_contents_ignored(self):
        self.assertEqual(codes("SELECT 'x = NULL' FROM t;"), [])

    def test_line_comment_ignored(self):
        self.assertEqual(codes("-- x = NULL\nSELECT id FROM t;"), [])

    def test_block_comment_ignored(self):
        self.assertEqual(
            codes("/* DELETE FROM t; */ SELECT id FROM t;"), [])

    def test_dollar_quoted_ignored(self):
        self.assertEqual(
            codes("SELECT * FROM t WHERE note = $$a = NULL$$;"), [])

    def test_escaped_quote_in_string(self):
        self.assertEqual(codes(
            "SELECT * FROM t WHERE name = 'it''s = NULL';"), [])

    def test_line_numbers(self):
        found = scan_text("SELECT id\nFROM t\nWHERE x = NULL;\n")
        self.assertEqual(found[0].line, 3)

    def test_clean_query_no_findings(self):
        self.assertEqual(codes(
            "SELECT u.id, COUNT(o.id) AS orders\n"
            "FROM users u\n"
            "LEFT JOIN orders o ON o.user_id = u.id\n"
            "WHERE u.active = 1 AND u.email IS NOT NULL\n"
            "GROUP BY u.id\n"
            "ORDER BY orders DESC, u.id\n"
            "LIMIT 10;"), [])


class Cli(unittest.TestCase):
    def test_stdin_clean_exit_0(self):
        rc, out, _ = run_cli(["-"], "SELECT id FROM t WHERE id = 1;")
        self.assertEqual(rc, 0)
        self.assertIn("0 error(s), 0 warning(s), 0 info", out)

    def test_stdin_info_only_exit_0(self):
        rc, out, _ = run_cli(["-"], "SELECT COUNT(email) FROM t;")
        self.assertEqual(rc, 0)
        self.assertIn("count-column", out)

    def test_stdin_warning_exit_1(self):
        rc, out, _ = run_cli(["-"], "SELECT * FROM t WHERE x = NULL;")
        self.assertEqual(rc, 1)
        self.assertIn("<stdin>:1: warning equals-null:", out)

    def test_missing_file_exit_2(self):
        rc, _, err = run_cli(["/nonexistent/nope.sql"])
        self.assertEqual(rc, 2)
        self.assertIn("no such file", err)

    def test_no_paths_exit_2(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli([])
        self.assertEqual(ctx.exception.code, 2)

    def test_json_format(self):
        rc, out, _ = run_cli(["--format", "json", "-"],
                             "SELECT * FROM t WHERE x = NULL;")
        self.assertEqual(rc, 1)
        payload = json.loads(out)
        self.assertEqual(payload["files"], 1)
        self.assertEqual(payload["summary"]["warning"], 1)
        self.assertEqual(payload["findings"][0]["code"],
                         "equals-null")

    def test_directory_scan_recursive(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.mkdir(os.path.join(tmp, "sub"))
            with open(os.path.join(tmp, "a.sql"), "w") as fh:
                fh.write("SELECT id FROM t;")
            with open(os.path.join(tmp, "sub", "b.sql"), "w") as fh:
                fh.write("DELETE FROM t;")
            with open(os.path.join(tmp, "notes.txt"), "w") as fh:
                fh.write("DELETE FROM t;")
            rc, out, _ = run_cli([tmp])
        self.assertEqual(rc, 1)
        self.assertIn("2 file(s)", out)
        self.assertIn("update-delete-without-where", out)

    def test_empty_directory_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, _, err = run_cli([tmp])
        self.assertEqual(rc, 2)
        self.assertIn("no *.sql files", err)

    def test_multiple_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for name in ("a.sql", "b.sql"):
                path = os.path.join(tmp, name)
                with open(path, "w") as fh:
                    fh.write("SELECT id FROM t;")
                paths.append(path)
            rc, out, _ = run_cli(paths)
        self.assertEqual(rc, 0)
        self.assertIn("2 file(s)", out)


if __name__ == "__main__":
    unittest.main()
