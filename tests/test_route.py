"""The route judge: it has to fail a route that was ignored, and pass one that came back.

scripts/check_route.py opens the console's links in a real browser; this tests the part
that decides, with synthetic reports, so the rules are provable without a Chrome in the
job. The reports below are the shape the probe emits - the fields are read out of the
rendered page, so a route parsed into a variable and never drawn fails here the same way
a route never parsed does.

The failures these tests pin are the ones this guard exists for, including the quietest:
a case whose document was never replaced, which is how a route test passes for releases
without testing anything.
"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check_route  # noqa: E402

CAPTURE = {"id": "cap-one", "file": "one.pcap", "counts": {"beacons": 15, "sessions": 0, "dns": 2}}
PICK = "beacons"
ROUTE_TAB = "dns"


def case(name, fragment, capture_open=False, file="", empty=True, tab=None, tabs_active=1,
         selected=None, selected_count=0, rows=0, corpus=4, fresh=True, ready=True, faults=(),
         sel_bg=None, plain_bg=None, sel_bar=None, panel_top=None, panel_height=None,
         panel_px=None, viewport_h=1000, timing_chip=False):
    return {
        "name": name, "fragment": fragment, "url": "http://127.0.0.1:1/" + fragment,
        "ready": ready, "faults": list(faults), "fresh": fresh,
        # The browser reports an empty location.hash for both "" and a lone "#".
        "hash": "" if fragment in ("", "#") else fragment,
        "captureOpen": capture_open, "file": file, "title": file, "empty": empty,
        "tab": tab, "tabsActive": tabs_active, "selected": selected,
        "selectedCount": selected_count, "rows": rows, "corpus": corpus, "tableText": "",
        "selBg": sel_bg, "plainBg": plain_bg, "selBar": sel_bar,
        "panelTop": panel_top, "panelHeight": panel_height,
        "panelVisiblePx": panel_px, "viewportH": viewport_h,
        "timingChip": timing_chip,
    }


def observed(**overrides):
    """The report a working console produces, with any case replaceable by name."""
    cases = {
        "route": case("route", "#/console/cap-one/dns/1", capture_open=True, file="one.pcap",
                      empty=False, tab="dns", selected="1", selected_count=1, rows=2,
                      sel_bg="rgb(219, 230, 246)", plain_bg="rgba(0, 0, 0, 0)",
                      sel_bar="rgb(29, 78, 216) 3px 0px 0px 0px inset",
                      panel_top=544, panel_height=456, panel_px=456),
        "trailing-slash": case("trailing-slash", "#/console/cap-one/dns/1/", capture_open=True,
                               file="one.pcap", empty=False, tab="dns", selected="1",
                               selected_count=1, rows=2),
        "empty-segment": case("empty-segment", "#/console/cap-one//1", capture_open=True,
                              file="one.pcap", empty=False, tab="beacons", selected="1",
                              selected_count=1, rows=15),
        "bare": case("bare", "#/console/cap-one", capture_open=True, file="one.pcap",
                     empty=False, tab="beacons", rows=15),
        "no-fragment": case("no-fragment", ""),
        "hash-only": case("hash-only", "#"),
        "unknown-capture": case("unknown-capture", "#/console/not-a-capture-in-this-corpus"),
    }
    for name, replacement in overrides.items():
        cases[name] = replacement
    return {"base": "http://127.0.0.1:1/", "cases": list(cases.values()),
            "control": {"sentinel_survived": True}}


def problems(**overrides):
    found, _checks = check_route.judge(observed(**overrides), CAPTURE, PICK, ROUTE_TAB)
    return " | ".join(found)


class Passes(unittest.TestCase):
    def test_the_console_that_comes_back_passes_every_rule(self):
        found, checks = check_route.judge(observed(), CAPTURE, PICK, ROUTE_TAB)
        self.assertEqual(found, [])
        self.assertGreaterEqual(checks, 40, "the rule count dropped; a check was removed, not fixed")


class Fails(unittest.TestCase):
    def test_a_route_that_never_opened_the_capture(self):
        joined = problems(route=case("route", "#/console/cap-one/dns/1"))
        self.assertIn("route: the capture never opened", joined)
        self.assertIn("route: the empty state is still on screen with a capture open", joined)

    def test_a_route_that_opened_a_different_capture(self):
        joined = problems(route=case("route", "#/console/cap-one/dns/1", capture_open=True,
                                     file="other.pcap", empty=False, tab="dns", selected="1",
                                     selected_count=1, rows=2))
        self.assertIn("opened 'other.pcap', the link named 'one.pcap'", joined)

    def test_a_tab_that_was_ignored(self):
        joined = problems(route=case("route", "#/console/cap-one/dns/1", capture_open=True,
                                     file="one.pcap", empty=False, tab="beacons", selected="1",
                                     selected_count=1, rows=15))
        self.assertIn("active tab is 'beacons', the link named 'dns'", joined)

    def test_a_row_that_was_ignored(self):
        joined = problems(route=case("route", "#/console/cap-one/dns/1", capture_open=True,
                                     file="one.pcap", empty=False, tab="dns", rows=2))
        self.assertIn("selected row is None, the link named row 1", joined)

    def test_a_tab_that_could_not_have_selected_row_one(self):
        joined = problems(route=case("route", "#/console/cap-one/dns/1", capture_open=True,
                                     file="one.pcap", empty=False, tab="dns", selected="1",
                                     selected_count=1, rows=1))
        self.assertIn("drew 1 rows, so row 1 could not have been selected", joined)

    def test_a_selection_nobody_can_see(self):
        joined = problems(route=case("route", "#/console/cap-one/dns/1", capture_open=True,
                                     file="one.pcap", empty=False, tab="dns", selected="1",
                                     selected_count=1, rows=2, sel_bg="rgb(244, 248, 254)",
                                     plain_bg="rgba(0, 0, 0, 0)", sel_bar="none",
                                     panel_top=544, panel_height=456, panel_px=456))
        self.assertIn("a reader cannot see which row the link named", joined)
        self.assertIn("1.07:1", joined)

    def test_a_tint_alone_is_not_enough_when_it_is_only_a_hair(self):
        joined = problems(route=case("route", "#/console/cap-one/dns/1", capture_open=True,
                                     file="one.pcap", empty=False, tab="dns", selected="1",
                                     selected_count=1, rows=2, sel_bg="rgb(248, 250, 253)",
                                     plain_bg="rgba(0, 0, 0, 0)", sel_bar="none",
                                     panel_top=544, panel_height=456, panel_px=456))
        self.assertIn("with no bar", joined)

    def test_a_bar_carries_a_selection_a_tint_cannot(self):
        found, _ = check_route.judge(observed(
            route=case("route", "#/console/cap-one/dns/1", capture_open=True, file="one.pcap",
                       empty=False, tab="dns", selected="1", selected_count=1, rows=2,
                       sel_bg="rgb(248, 250, 253)", plain_bg="rgba(0, 0, 0, 0)",
                       sel_bar="rgb(29, 78, 216) 3px 0px 0px 0px inset",
                       panel_top=544, panel_height=456, panel_px=456)),
            CAPTURE, PICK, ROUTE_TAB)
        self.assertEqual(found, [])

    def test_a_panel_the_selection_produced_that_is_off_screen(self):
        joined = problems(route=case("route", "#/console/cap-one/dns/1", capture_open=True,
                                     file="one.pcap", empty=False, tab="dns", selected="1",
                                     selected_count=1, rows=2, sel_bg="rgb(219, 230, 246)",
                                     plain_bg="rgba(0, 0, 0, 0)",
                                     sel_bar="rgb(29, 78, 216) 3px 0px 0px 0px inset",
                                     panel_top=988, panel_height=456, panel_px=12))
        self.assertIn("12px of the 456px detail panel is on screen", joined)
        self.assertIn("the row was selected and the reader sees nothing", joined)

    def test_no_panel_at_all_for_the_selected_row(self):
        joined = problems(route=case("route", "#/console/cap-one/dns/1", capture_open=True,
                                     file="one.pcap", empty=False, tab="dns", selected="1",
                                     selected_count=1, rows=2, sel_bg="rgb(219, 230, 246)",
                                     plain_bg="rgba(0, 0, 0, 0)",
                                     sel_bar="rgb(29, 78, 216) 3px 0px 0px 0px inset"))
        self.assertIn("no detail panel was drawn for the row the link selected", joined)

    def test_a_timing_chip_on_a_capture_the_reader_did_not_run(self):
        joined = problems(route=case("route", "#/console/cap-one/dns/1", capture_open=True,
                                     file="one.pcap", empty=False, tab="dns", selected="1",
                                     selected_count=1, rows=2, sel_bg="rgb(219, 230, 246)",
                                     plain_bg="rgba(0, 0, 0, 0)",
                                     sel_bar="rgb(29, 78, 216) 3px 0px 0px 0px inset",
                                     panel_top=544, panel_height=456, panel_px=456,
                                     timing_chip=True))
        self.assertIn("shows a timing chip", joined)

    def test_a_trailing_slash_that_changed_the_screen(self):
        joined = problems(**{"trailing-slash": case("trailing-slash", "#/console/cap-one/dns/1/",
                                                    capture_open=True, file="one.pcap", empty=False,
                                                    tab="beacons", selected="1",
                                                    selected_count=1, rows=15)})
        self.assertIn("trailing-slash: tab, rows differ from the same route without the slash", joined)

    def test_an_empty_segment_taken_as_the_tab(self):
        joined = problems(**{"empty-segment": case("empty-segment", "#/console/cap-one//1",
                                                   capture_open=True, file="one.pcap", empty=False,
                                                   tab="", selected="1", selected_count=1,
                                                   rows=15)})
        self.assertIn("an empty segment must not become the tab", joined)

    def test_a_bare_route_that_selects_a_row(self):
        joined = problems(bare=case("bare", "#/console/cap-one", capture_open=True,
                                    file="one.pcap", empty=False, tab="beacons", selected="1",
                                    selected_count=1, rows=15))
        self.assertIn("a row reads as selected ('1') with no row in the route", joined)

    def test_no_route_that_opened_a_capture(self):
        joined = problems(**{"no-fragment": case("no-fragment", "", capture_open=True,
                                                 file="one.pcap", empty=False, tab="beacons",
                                                 rows=15)})
        self.assertIn("no-fragment: a capture opened with no route in the URL", joined)

    def test_an_unknown_capture_that_opened_something(self):
        joined = problems(**{"unknown-capture": case("unknown-capture", "#/console/nope",
                                                     capture_open=True, file="one.pcap",
                                                     empty=False, tab="beacons")})
        self.assertIn("a capture opened for an id that is not in the corpus", joined)

    def test_a_case_whose_document_was_never_replaced(self):
        joined = problems(bare=case("bare", "#/console/cap-one", capture_open=True,
                                    file="one.pcap", empty=False, tab="beacons", rows=15,
                                    fresh=False))
        self.assertIn("bare: the document was not replaced before the assertion", joined)

    def test_a_page_fault(self):
        joined = problems(**{"empty-segment": case("empty-segment", "#/console/cap-one//1",
                                                   capture_open=True, file="one.pcap",
                                                   empty=False, tab="beacons", selected="1",
                                                   selected_count=1, rows=15,
                                                   faults=["uncaught: TypeError: x is not a function"])})
        self.assertIn("empty-segment: the page logged a fault: uncaught: TypeError", joined)

    def test_a_page_that_never_finished_booting(self):
        joined = problems(**{"no-fragment": case("no-fragment", "", ready=False, corpus=0)})
        self.assertIn("no-fragment: the page never finished booting in time", joined)
        self.assertIn("the corpus strip drew 0 stats", joined)

    def test_a_control_that_did_not_reproduce_the_trap(self):
        report = observed()
        report["control"] = {"sentinel_survived": False}
        found, _ = check_route.judge(report, CAPTURE, PICK, ROUTE_TAB)
        self.assertIn("the trap this guard avoids was not reproduced", " | ".join(found))

    def test_a_probe_that_dropped_a_case(self):
        report = observed()
        report["cases"] = [c for c in report["cases"] if c["name"] != "hash-only"]
        found, _ = check_route.judge(report, CAPTURE, PICK, ROUTE_TAB)
        self.assertIn("the probe did not report case(s): hash-only", " | ".join(found))

    def test_a_routed_tab_that_cannot_be_told_from_the_default(self):
        # The selector refuses this capture, but if the judge were ever handed it, the tab
        # assertion would be vacuous and the judge has to say so.
        found, _ = check_route.judge(observed(), CAPTURE, PICK, PICK)
        self.assertIn("could not be told from the default", " | ".join(found))


class CannotDecideIsNotAPass(unittest.TestCase):
    """A browser that stalls must not read as a pass, and must not hang the sweep."""

    def test_a_stalled_browser_returns_cannot_decide_and_exits_three(self):
        import contextlib
        import io
        from unittest import mock

        with mock.patch.object(check_route, "which", return_value="/usr/bin/true"), \
             mock.patch.object(check_route, "probe",
                               side_effect=check_route.CannotDecide("the browser never answered")), \
             mock.patch.object(sys, "argv", ["check_route.py"]):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                status = check_route.main()
        # The fleet standard: 0 verified, 1 wrong, 2 usage error, 3 cannot decide. A stall is
        # not a red build, but it is not a green one either - nothing was measured, and a code
        # that says "verified" over an unmeasured question is the fault this whole class of
        # guard exists to remove. The sweep reads 3 as a skip and names it.
        self.assertEqual(status, 3, "a stall is not a red build, and not a green one either")
        self.assertIn("cannot decide: the browser never answered", out.getvalue())
        self.assertIn("skipped, not counted", out.getvalue())


class Selects(unittest.TestCase):
    def test_the_capture_is_chosen_so_the_route_tab_differs_from_the_pick(self):
        capture, pick, route_tab = check_route.pick_capture(iter([CAPTURE]))
        self.assertEqual(capture["id"], "cap-one")
        self.assertEqual(pick, "beacons")
        self.assertEqual(route_tab, "dns")
        self.assertNotEqual(pick, route_tab)

    def test_a_corpus_with_one_row_a_tab_is_refused(self):
        thin = {"id": "thin", "file": "thin.pcap", "counts": {"beacons": 1, "sessions": 1, "dns": 1}}
        capture, _pick, _route = check_route.pick_capture(iter([thin]))
        self.assertIsNone(capture, "one row a tab cannot tell row 1 from no row at all")

    def test_a_capture_with_no_second_tab_is_refused(self):
        one_tab = {"id": "one", "file": "one.pcap", "counts": {"beacons": 9, "sessions": 0, "dns": 0}}
        capture, _pick, _route = check_route.pick_capture(iter([one_tab]))
        self.assertIsNone(capture, "with one tab populated the route's tab is the default tab")

    def test_the_fragments_are_built_from_the_capture_id(self):
        cases = {c["name"]: c["fragment"] for c in check_route.build_cases(CAPTURE, PICK, ROUTE_TAB)}
        self.assertEqual(cases["route"], "#/console/cap-one/dns/1")
        self.assertEqual(cases["trailing-slash"], "#/console/cap-one/dns/1/")
        self.assertEqual(cases["empty-segment"], "#/console/cap-one//1")
        self.assertEqual(cases["bare"], "#/console/cap-one")
        self.assertEqual(cases["no-fragment"], "")
        self.assertEqual(cases["hash-only"], "#")

    def test_counts_follow_the_console_thresholds(self):
        counts = check_route.tab_counts({
            "beacons": [{"score": 45}, {"score": 44.9}],
            "sessions": [{"score": 50}, {"score": 49.9}],
            "dns_tunnels": [{"score": 45}, {"score": 30}],
        })
        self.assertEqual(counts, {"beacons": 1, "sessions": 1, "dns": 1})


if __name__ == "__main__":
    unittest.main()
