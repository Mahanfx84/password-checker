"""A small password strength checker."""

from .checker import Result, check_password, pwned_count

__all__ = ["Result", "check_password", "pwned_count"]
__version__ = "1.0.0"
