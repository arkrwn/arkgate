#!/usr/bin/env python3
"""Tests for check-release.py."""

import importlib.util
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "check_release", Path(__file__).with_name("check-release.py")
)
check_release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check_release)


class Expand(unittest.TestCase):
    def test_relative_links_point_at_the_tag(self):
        text = "- [admin](docs/admin.md), [deploy](deploy/compose#admin-role) and [release](docs/release.md#verify)"
        out = check_release.expand(text, "v0.1.0-rc.2")
        self.assertIn(
            "[admin](https://github.com/arkrwn/arkgate/blob/v0.1.0-rc.2/docs/admin.md)",
            out,
        )
        self.assertIn(
            "[deploy](https://github.com/arkrwn/arkgate/tree/v0.1.0-rc.2/deploy/compose#admin-role)",
            out,
        )
        self.assertIn(
            "[release](https://github.com/arkrwn/arkgate/blob/v0.1.0-rc.2/docs/release.md#verify)",
            out,
        )

    def test_absolute_and_anchor_links_stay(self):
        text = "[site](https://example.com/a) [mail](mailto:a@example.com) [top](#top)"
        self.assertEqual(check_release.expand(text, "v1.0.0"), text)

    def test_a_missing_section_is_empty(self):
        self.assertEqual(check_release.notes("v99.99.99"), "")


if __name__ == "__main__":
    unittest.main()
