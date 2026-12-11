"""
Terminal output helpers.

Windows consoles commonly run a legacy code page such as cp1252, which cannot
encode the glyphs GuardRail decorates its output with. Writing one raises
UnicodeEncodeError and takes the whole command down — a scanner that crashes
while reporting is worse than one that prints plainly.

Two layers guard against that:

* `make_output_safe()` puts stdout and stderr into `errors="replace"` mode, so
  no character can ever abort a run.
* `glyph()` picks an ASCII stand-in up front when the console cannot represent
  the character, so output stays readable instead of filling with `?`.
"""

from __future__ import annotations

import sys


def make_output_safe() -> None:
    """Make stdout/stderr tolerate characters the console cannot encode."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:  # a stream replaced by a test harness or pipe
            continue
        try:
            reconfigure(errors="replace")
        except (ValueError, OSError):  # pragma: no cover - stream not reconfigurable
            pass


def supports(text: str) -> bool:
    """True when stdout's encoding can represent every character in `text`."""
    encoding = getattr(sys.stdout, "encoding", None) or "ascii"
    try:
        text.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        return False
    return True


def glyph(preferred: str, fallback: str) -> str:
    """Return `preferred` if the console can print it, else `fallback`."""
    return preferred if supports(preferred) else fallback


# Fallbacks avoid square brackets, which Rich would parse as markup tags.
CHECK = glyph("✓", "OK")        # ✓
ELLIPSIS = glyph("…", "...")    # …
DASH = glyph("—", "-")          # —
