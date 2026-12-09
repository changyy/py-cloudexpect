"""
Single source of truth for the package version.

Version scheme: ``1.YYYYmmdd.1HHmmss`` (release date and time; the leading 1 keeps the last part from
starting with 0). Consumed by the CLI (``--version``) and by the build backend (pyproject.toml
``[tool.hatch.version]``).
"""

__version__ = "1.20261209.1085059"
