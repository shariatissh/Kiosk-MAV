"""Builds docs/ARCHITECTURE-OVERVIEW.md (Mermaid) and docs/architecture-overview.html (offline SVG) from one source."""
import os, runpy
here = os.path.dirname(os.path.abspath(__file__))
for f in ("build_md.py", "build_html.py"):
    runpy.run_path(os.path.join(here, f), run_name="__main__")
