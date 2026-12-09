#!/usr/bin/env python3
"""Acceptance tests for the security-review findings F-1, F-2 and F-3.

Run from the repo root:  python3 -m unittest discover -s tests -v
Standard library only, like the skill itself.
"""
import copy
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILL = ROOT / "skills" / "fix-today"
sys.path.insert(0, str(SKILL))

import tickets  # noqa: E402
from render import md_escape, md_fence  # noqa: E402

EXAMPLE_TICKETS = json.loads((SKILL / "examples" / "2026-10-08-tickets.json").read_text())
EXAMPLE_BRIEFING = json.loads((SKILL / "examples" / "2026-10-08.json").read_text())

FENCE_BREAKOUT = "Apply KB5046612.\n```\n# Forged heading\n[Approve change](https://evil.example/)"
LINK = "[Approve change](https://evil.example/)"


def fenced_blocks(markdown):
    """Split Markdown into fenced code blocks per CommonMark 0.31 §4.5.

    Returns a list of (opening_line_no, closing_line_no) and the lines that sit
    outside every block. A closing fence is a line indented at most 3 spaces whose
    fence run uses the opening character, is at least as long, and is followed
    only by whitespace.
    """
    blocks, outside, open_at, opener = [], [], None, None
    for i, line in enumerate(markdown.split("\n")):
        if opener is None:
            m = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
            if m and not (m.group(1)[0] == "`" and "`" in line[m.end():]):
                open_at, opener = i, m.group(1)
            else:
                outside.append(line)
        else:
            m = re.match(r"^ {0,3}(`{3,}|~{3,})[ \t]*$", line)
            if m and m.group(1)[0] == opener[0] and len(m.group(1)) >= len(opener):
                blocks.append((open_at, i))
                opener = None
    if opener is not None:
        blocks.append((open_at, None))
    return blocks, outside


class F1FenceBreakout(unittest.TestCase):
    def test_md_fence_outlasts_any_backtick_run(self):
        body = "a ``` b\n```\n``````\n  ````` "
        blocks, outside = fenced_blocks(md_fence(body))
        self.assertEqual(len(blocks), 1)
        self.assertEqual(outside, [])

    def test_crafted_change_line_stays_inside_the_ticket_block(self):
        """Acceptance: a `change` entry with ``` + a newline renders entirely in the block.

        Validation would reject this data (see the next test); this proves the
        renderer is safe even if such text reached it anyway.
        """
        data = copy.deepcopy(EXAMPLE_TICKETS)
        host = data["hosts"][0]
        host["change"] = [FENCE_BREAKOUT] + host["change"]
        md = md_fence(tickets.ticket(host, data))
        blocks, outside = fenced_blocks(md)
        self.assertEqual(blocks, [(0, len(md.split("\n")) - 1)], "block closed early")
        self.assertEqual(outside, [])

    def test_validator_rejects_fences_and_newlines_in_ticket_fields(self):
        for field in ("change", "summary", "interim", "risk", "notes"):
            for bad in ("before ``` after", "two\nlines", "~~~", "trailing newline\n"):
                with self.subTest(field=field, bad=bad):
                    data = copy.deepcopy(EXAMPLE_TICKETS)
                    data["hosts"][0][field] = [bad]
                    with self.assertRaises(SystemExit) as cm:
                        tickets.validate(data)
                    self.assertEqual(cm.exception.code, 2)

    def test_validator_rejects_non_numeric_plugin_ids(self):
        data = copy.deepcopy(EXAMPLE_TICKETS)
        pid = data["hosts"][0]["plugins"][0]
        data["plugins"]["1\n```\n# x"] = data["plugins"][pid]
        with self.assertRaises(SystemExit):
            tickets.validate(data)

    def test_example_data_still_validates(self):
        tickets.validate(copy.deepcopy(EXAMPLE_TICKETS))

    def test_not_covered_link_renders_as_literal_text(self):
        """Acceptance: a `not_covered` value containing a Markdown link renders as literal text."""
        data = copy.deepcopy(EXAMPLE_TICKETS)
        data["not_covered"] = [LINK, "<b>x</b> ![img](https://evil.example/i.png)"]
        with tempfile.TemporaryDirectory() as d:
            src, dst = Path(d) / "t.json", Path(d) / "t.md"
            src.write_text(json.dumps(data))
            subprocess.run([sys.executable, str(SKILL / "tickets.py"), str(src), str(dst)],
                           check=True, capture_output=True)
            md = dst.read_text()
        self.assertIn(r"**Not covered:** \[Approve change\](https://evil.example/)", md)
        self.assertIn(r"\<b\>x\</b\> \!\[img\]", md)
        _, outside = fenced_blocks(md)
        self.assertFalse([l for l in outside if re.search(r"(?<!\\)\[[^\]]*(?<!\\)\]\(", l)],
                         "unescaped link outside the ticket blocks")

    def test_md_escape_flattens_lines(self):
        self.assertEqual(md_escape("a\n# b"), r"a \# b")


class F1CompareOutput(unittest.TestCase):
    def test_comparison_link_renders_as_literal_text(self):
        """Acceptance: a comparison value containing a Markdown link renders as literal text."""
        prev = copy.deepcopy(EXAMPLE_BRIEFING)
        cur = copy.deepcopy(EXAMPLE_BRIEFING)
        cur["run_date"] = "2026-10-09"
        cur["rows"][0]["plugin_ids"] = ["999999"]
        cur["rows"][0]["vulnerability"] = LINK + "\n# Forged"
        with tempfile.TemporaryDirectory() as d:
            for run, data in (("2026-10-08", prev), ("2026-10-09", cur)):
                (Path(d) / run).mkdir()
                (Path(d) / run / f"fixtoday-{run}.json").write_text(json.dumps(data))
            out = subprocess.run([sys.executable, str(SKILL / "compare.py"), d, "2026-10-09"],
                                 check=True, capture_output=True, text=True).stdout
        self.assertIn(r"- \[Approve change\](https://evil.example/) \# Forged", out)
        self.assertNotIn("\n# Forged", out)


class F2PinnedInstall(unittest.TestCase):
    def test_readme_pins_mcp_remote(self):
        readme = (ROOT / "README.md").read_text()
        self.assertRegex(readme, r'"mcp-remote@\d+\.\d+\.\d+"')

    def test_no_install_instruction_resolves_a_bare_package_name(self):
        for path in ROOT.rglob("*"):
            if ".git" in path.parts or path.suffix not in {".md", ".json", ".sh", ".py"}:
                continue
            text = path.read_text(errors="ignore")
            with self.subTest(path=str(path.relative_to(ROOT))):
                self.assertNotRegex(text, r'"-y",\s*"(?![^"]*@\d)[^"]+"')
                self.assertNotRegex(text, r"\bnpx\s+(-y\s+)?(?![^\s@]*@\d)[a-z@][\w./-]*(\s|$)")


class F3Sri(unittest.TestCase):
    def test_every_external_script_has_sri(self):
        html = (SKILL / "template.html").read_text()
        scripts = re.findall(r"<script[^>]+src=[\"']https?://[^>]*>", html)
        self.assertTrue(scripts)
        for tag in scripts:
            self.assertRegex(tag, r'integrity="sha(384|512)-[A-Za-z0-9+/=]+"')
            self.assertIn('crossorigin="anonymous"', tag)


if __name__ == "__main__":
    unittest.main()
