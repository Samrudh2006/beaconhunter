"""The CTA state judge: it has to fail a control with no states, and pass one with them.

scripts/measure_cta.py measures a real browser; this tests the part that decides, with
synthetic measurements, so CI can prove the rules are not vacuous without a Chrome in the
job. The measured-before numbers are in results/cta.json; the after numbers replace them
when the design patch lands.
"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import measure_cta  # noqa: E402


def state(fill, filter_, transform="none", contrast=8.0, ring_width="0px",
          ring_offset="0px", ring_contrast=None, outline="none", element="A:Use now",
          text="Use now"):
    return {
        "fill": fill, "filter": filter_, "transform": transform, "text": text,
        "labelContrast": contrast, "outlineWidth": ring_width,
        "outlineOffset": ring_offset, "ringContrast": ring_contrast,
        "outlineStyle": outline, "element": element,
    }


def measurement(states, theme="light", width=1440, tabs=3, reduced=True):
    return {"theme": theme, "width": width, "tab_presses": tabs,
            "reduced_motion_matches": reduced, "states": states}


BARE = measurement({
    "rest": state("rgb(29, 78, 216)", "none"),
    "hover": state("rgb(29, 78, 216)", "none"),
    "press": state("rgb(29, 78, 216)", "none"),
    "focus": state("rgb(29, 78, 216)", "none", ring_width="1px", ring_offset="1px",
                   ring_contrast=1.02, outline="solid"),
    "hover_reduced": state("rgb(29, 78, 216)", "none"),
})

WORKING = measurement({
    "rest": state("rgb(29, 78, 216)", "none"),
    "hover": state("rgb(29, 78, 216)", "brightness(0.92)"),
    "press": state("rgb(29, 78, 216)", "brightness(0.84)"),
    "focus": state("rgb(29, 78, 216)", "none", ring_width="2px", ring_offset="3px",
                   ring_contrast=7.4, outline="solid"),
    "hover_reduced": state("rgb(29, 78, 216)", "brightness(0.92)"),
})


class Judge(unittest.TestCase):
    def test_a_control_with_no_pointer_state_fails_every_rule(self):
        problems = measure_cta.judge(BARE)
        joined = " | ".join(problems)
        self.assertIn("hover looks identical to rest", joined)
        self.assertIn("press reads identically to hover", joined)
        self.assertIn("focus ring is 1px wide", joined)
        self.assertIn("focus ring offset is 1px", joined)
        self.assertIn("reduced motion dropped the colour change too", joined)

    def test_a_control_with_states_passes(self):
        self.assertEqual([], measure_cta.judge(WORKING))

    def test_an_unreadable_label_fails_even_with_states(self):
        broken = measurement(dict(WORKING["states"], hover=state("rgb(29, 78, 216)",
                                                                 "brightness(0.92)",
                                                                 contrast=2.1)))
        joined = " | ".join(measure_cta.judge(broken))
        self.assertIn("label contrast 2.1:1 in hover", joined)

    def test_a_missing_ring_fails(self):
        broken = measurement(dict(WORKING["states"], focus=state(
            "rgb(29, 78, 216)", "none", ring_width="0px", ring_offset="0px",
            ring_contrast=None, outline="none", element="BODY:")))
        joined = " | ".join(measure_cta.judge(broken))
        self.assertIn("not the control", joined)
        self.assertIn("has no outline", joined)

    def test_reduced_motion_must_keep_the_colour_change(self):
        broken = measurement(dict(WORKING["states"],
                                  hover_reduced=state("rgb(29, 78, 216)", "none")))
        joined = " | ".join(measure_cta.judge(broken))
        self.assertIn("reduced motion dropped the colour change too", joined)

    def test_the_guard_says_so_when_it_cannot_render(self):
        source = open(os.path.join(ROOT, "scripts", "measure_cta.py"), encoding="utf-8").read()
        self.assertIn("cannot decide:", source)
        self.assertIn("CHROME_CANDIDATES", source)


if __name__ == "__main__":
    unittest.main()
