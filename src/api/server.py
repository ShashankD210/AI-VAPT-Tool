"""Canonical FastAPI entry point.

The application factory and its routes live in vapt_tool.py. Re-exporting it
here keeps the documented module path consistent without maintaining a second,
incomplete API implementation.
"""
from vapt_tool import create_app

__all__ = ["create_app"]
