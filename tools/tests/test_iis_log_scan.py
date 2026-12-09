"""Unit tests for the NemesIIS IIS-log scanner: classifier and W3C parser."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import iis_log_scan as s  # noqa: E402


class ClassifyTest(unittest.TestCase):
    def test_benign_request_has_no_markers(self):
        markers, sev = s.classify("/app/default.aspx?id=42")
        self.assertEqual(markers, [])
        self.assertEqual(sev, "info")

    def test_benign_cookieless_session_is_not_flagged(self):
        # A normal cookieless ASP.NET session token with no smuggling must not alert.
        markers, sev = s.classify("/(S(abc123xyz))/home/default.aspx")
        self.assertEqual(markers, [])
        self.assertEqual(sev, "info")

    def test_encoded_curly_quote_is_critical(self):
        markers, sev = s.classify("/(X(A))/:%E2%80%9CX-Marker%E2%80%9D/foo.aspx")
        self.assertIn("unicode_quote_breakout", markers)
        self.assertEqual(sev, "critical")

    def test_percent_u_curly_quote_is_critical(self):
        markers, sev = s.classify("/x/%u201CX%u201D/y.aspx")
        self.assertIn("unicode_quote_breakout", markers)
        self.assertEqual(sev, "critical")

    def test_raw_line_separator_is_critical(self):
        markers, sev = s.classify("/x/ /y.aspx")
        self.assertIn("unicode_quote_breakout", markers)
        self.assertEqual(sev, "critical")

    def test_winsxs_aspnet_webadmin_target_is_critical(self):
        uri = "/a/Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f_none_x/default.aspx"
        markers, sev = s.classify(uri)
        self.assertIn("winsxs_aspnet_webadmin", markers)
        self.assertEqual(sev, "critical")

    def test_three_dot_traversal_is_high(self):
        markers, sev = s.classify("/.../.../.../foo.aspx")
        self.assertIn("three_dot_traversal", markers)
        self.assertEqual(sev, "high")

    def test_cookieless_plus_threedot_is_critical(self):
        markers, sev = s.classify("/(X(A))/.../.../bar.aspx")
        self.assertIn("cookieless_smuggle", markers)
        self.assertIn("three_dot_traversal", markers)
        self.assertEqual(sev, "critical")

    def test_backslash_traversal_is_high(self):
        markers, sev = s.classify("/(X(A))/p/ssss/..?%5c..%5c..?q=1")
        self.assertIn("backslash_traversal", markers)
        self.assertIn(sev, ("high", "critical"))

    def test_assembled_exploit_shape_is_critical(self):
        uri = ("/(X(A))/:%E2%80%9Ccode%E2%80%9D/.../.../.../.../.../.../.../.../"
               "Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f/default.aspx/"
               "ssss/..?%5c..%5c..?x")
        markers, sev = s.classify(uri)
        self.assertEqual(sev, "critical")
        for m in ("unicode_quote_breakout", "winsxs_aspnet_webadmin",
                  "three_dot_traversal", "cookieless_smuggle", "backslash_traversal"):
            self.assertIn(m, markers)


class Status2xxTest(unittest.TestCase):
    def test_2xx_is_true(self):
        self.assertTrue(s.is_2xx("200"))
        self.assertTrue(s.is_2xx(" 204 "))

    def test_non_2xx_is_false(self):
        for st in ("404", "500", "302", "", "-", "20", "2000"):
            self.assertFalse(s.is_2xx(st), st)


class ParserTest(unittest.TestCase):
    FIELDS = "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status cs(User-Agent)"

    def test_fields_header_then_benign_row(self):
        p = s.W3CParser()
        self.assertIsNone(p.parse(self.FIELDS))
        row = p.parse("2026-12-09 10:00:00 10.0.0.9 GET /default.aspx id=42 200 Mozilla/5.0")
        self.assertIsNotNone(row)
        self.assertEqual(row["uri"], "/default.aspx?id=42")
        self.assertEqual(row["c_ip"], "10.0.0.9")
        self.assertEqual(row["method"], "GET")

    def test_dash_query_is_omitted(self):
        p = s.W3CParser()
        p.parse(self.FIELDS)
        row = p.parse("2026-12-09 10:00:01 10.0.0.9 GET /a/b.aspx - 200 curl/8.0")
        self.assertEqual(row["uri"], "/a/b.aspx")

    def test_comment_lines_return_none(self):
        p = s.W3CParser()
        self.assertIsNone(p.parse("#Software: Microsoft Internet Information Services 10.0"))
        self.assertIsNone(p.parse(""))

    def test_malicious_row_classifies_critical(self):
        p = s.W3CParser()
        p.parse(self.FIELDS)
        row = p.parse("2026-12-09 10:00:02 45.9.9.9 GET "
                      "/x/Windows/WinSxS/x86_netfx4-aspnet_webadmin_b/default.aspx - 200 -")
        markers, sev = s.classify(row["uri"])
        self.assertEqual(sev, "critical")
        self.assertIn("winsxs_aspnet_webadmin", markers)


class HuntressMarkersTest(unittest.TestCase):
    """Markers added from Huntress SOC telemetry, 2026-12-09."""

    def test_path_prefix_marker_is_critical(self):
        markers, sev = s.classify('/:%E2%80%9D,1)foo/.../bar')
        self.assertIn("path_prefix_marker", markers)
        self.assertEqual(sev, "critical")

    def test_raw_utf8_path_prefix_is_critical(self):
        markers, sev = s.classify('/:\u201d,1)x')
        self.assertIn("path_prefix_marker", markers)
        self.assertEqual(sev, "critical")

    def test_benign_uri_ending_in_comma_one_paren_is_not_flagged(self):
        markers, _ = s.classify("/report.aspx?id=1,1)")
        self.assertNotIn("path_prefix_marker", markers)

    def test_vb_codegen_with_percent20_is_critical(self):
        uri = ("/(X(A))/:%E2%80%9D,1)z/Shared%20Sub%20New()%20:"
               "HttpContext.Current.Response.Write(1)/x.aspx")
        markers, sev = s.classify(uri)
        self.assertIn("vb_codegen_inject", markers)
        self.assertEqual(sev, "critical")

    def test_vb_codegen_with_plus_is_critical(self):
        # IIS logs a space in the path as "+".
        uri = "/(X(A))/z/Shared+Sub+New()+HttpContext.Current.Response.Write(1)/x.aspx"
        markers, sev = s.classify(uri)
        self.assertIn("vb_codegen_inject", markers)
        self.assertEqual(sev, "critical")

    def test_wrapper_tail_is_critical(self):
        uri = "/(X(A))/z/Sub+R(__ctrl)+#Const+P=1+#EndIf/x.aspx"
        markers, sev = s.classify(uri)
        self.assertIn("vb_codegen_inject", markers)
        self.assertEqual(sev, "critical")

    def test_bare_shared_sub_new_without_response_object_is_not_flagged(self):
        markers, _ = s.classify("/blog/Shared+Sub+New+pattern+in+code")
        self.assertNotIn("vb_codegen_inject", markers)

    def test_winsxs_default_aspx_after_dot_run_is_critical(self):
        uri = ("/.../.../.../.../.../.../.../.../Windows/WinSxS/"
               "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15920.100_none_e62aa92153a1f37b/"
               "default.aspx/pad")
        markers, sev = s.classify(uri)
        self.assertIn("winsxs_default_aspx", markers)
        self.assertEqual(sev, "critical")

    def test_winsxs_default_aspx_without_dot_run_only_matches_generic_marker(self):
        uri = "/Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a/default.aspx"
        markers, _ = s.classify(uri)
        self.assertNotIn("winsxs_default_aspx", markers)
        self.assertIn("winsxs_aspnet_webadmin", markers)

    def test_loader_output_readback_is_high(self):
        markers, sev = s.classify("/o_a1b2c3.txt")
        self.assertIn("loader_output_readback", markers)
        self.assertEqual(sev, "high")

    def test_wordlike_output_name_is_not_flagged(self):
        _markers, sev = s.classify("/downloads/o_report.txt")
        self.assertEqual(sev, "info")

    def test_full_huntress_payload_is_critical(self):
        uri = ("/(X(A))/:%E2%80%9D,1)code%E2%80%9D/Shared+Sub+New()+"
               "HttpContext.Current.Response.Write(1)/.../.../.../.../.../.../.../.../"
               "Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_none_x/"
               "default.aspx/pad")
        markers, sev = s.classify(uri)
        self.assertEqual(sev, "critical")
        for m in ("path_prefix_marker", "vb_codegen_inject", "winsxs_default_aspx",
                  "three_dot_traversal"):
            self.assertIn(m, markers)


class HuntressHuntSignalsTest(unittest.TestCase):
    """Supporting signals from the Huntress hunt guidance."""

    def test_question_then_backslash_is_flagged(self):
        markers, _ = s.classify("/x/aaaa/..?\\..\\?x")
        self.assertIn("question_in_path", markers)

    def test_ordinary_query_string_is_not_flagged(self):
        markers, _ = s.classify("/page.aspx?id=1")
        self.assertNotIn("question_in_path", markers)

    def test_padding_only_path_in_range_is_flagged(self):
        markers, _ = s.classify("/" + "A"*250 + "/x.aspx")
        self.assertIn("padding_only_path", markers)

    def test_long_but_varied_path_is_not_padding(self):
        markers, _ = s.classify("/" + "A"*120 + "B"*120 + "/x.aspx")
        self.assertNotIn("padding_only_path", markers)

    def test_missing_user_agent_is_noted(self):
        markers, _ = s.classify("/x/Windows/WinSxS/aspnet_webadmin_b/default.aspx", None, "-")
        self.assertIn("no_user_agent", markers)

    def test_real_user_agent_is_not_noted(self):
        markers, _ = s.classify("/page.aspx", None, "Mozilla/5.0")
        self.assertNotIn("no_user_agent", markers)


class FolderEnumerationTest(unittest.TestCase):
    """Huntress: same payload, different WinSxS folders, inside one second."""

    def test_extracts_folder_name(self):
        uri = "/x/Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_x/default.aspx"
        self.assertEqual(s.winsxs_folder(uri), "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_x")

    def test_no_folder_returns_none(self):
        self.assertIsNone(s.winsxs_folder("/default.aspx?id=1"))

    def test_two_folders_in_one_second_is_enumeration(self):
        ev = [
            {"c_ip": "10.0.0.9", "date": "2026-12-09", "time": "10:00:01", "uri": "/a/WinSxS/folderA/default.aspx"},
            {"c_ip": "10.0.0.9", "date": "2026-12-09", "time": "10:00:01", "uri": "/a/WinSxS/folderB/default.aspx"},
        ]
        hits = s.find_folder_enumeration(ev)
        self.assertEqual(len(hits), 1)
        self.assertEqual(len(hits[0][1]), 2)

    def test_single_folder_is_not_enumeration(self):
        ev = [{"c_ip": "10.0.0.9", "date": "2026-12-09", "time": "10:00:01",
               "uri": "/a/WinSxS/folderA/default.aspx"}]
        self.assertEqual(s.find_folder_enumeration(ev), [])

    def test_different_seconds_are_not_enumeration(self):
        ev = [
            {"c_ip": "10.0.0.9", "date": "2026-12-09", "time": "10:00:01", "uri": "/a/WinSxS/folderA/default.aspx"},
            {"c_ip": "10.0.0.9", "date": "2026-12-09", "time": "10:00:09", "uri": "/a/WinSxS/folderB/default.aspx"},
        ]
        self.assertEqual(s.find_folder_enumeration(ev), [])


if __name__ == "__main__":
    unittest.main()
