"""Hermetic checks for the PR3 DRONA/decapitation runner."""
import unittest

from chakravyuh import exhibition_drona


class InputTests(unittest.TestCase):
    def test_source_inputs_include_the_runner_and_drona(self):
        names = exhibition_drona.inputs()
        self.assertIn("chakravyuh/exhibition_drona.py", names)
        self.assertIn("chakravyuh/drona.py", names)
        self.assertTrue(all(len(value) == 64 for value in names.values()))


if __name__ == "__main__":
    unittest.main()
