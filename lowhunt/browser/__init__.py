"""Optional browser rendering (F1).

Importing this package costs nothing: it pulls in no dependency, and the browser
itself is only started when render() is called. A scan without --render js never
touches it, which is what keeps the zero-dependency promise for everyone else.
"""

from __future__ import annotations

from lowhunt.browser.chrome import BrowserUnavailable, find_chrome, render
from lowhunt.browser.spa import discover

__all__ = ["BrowserUnavailable", "discover", "find_chrome", "render"]