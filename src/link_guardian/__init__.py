"""Link Guardian package."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("link-guardian")
except PackageNotFoundError:
    __version__ = "0+unknown"
