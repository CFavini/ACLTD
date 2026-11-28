"""ACLTD reference MCP server (REFERENCE ONLY). See docs/REFERENCE_ADAPTER.md."""
import os
import sys

try:  # Running from a repository checkout: make the sibling adapter importable.
    import acltd_reference  # noqa: F401
except ImportError:
    _repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    sys.path.insert(0, os.path.join(_repo, "adapters", "reference"))
    import acltd_reference  # noqa: F401

__version__ = "0.1.0"
REFERENCE_ONLY = True
