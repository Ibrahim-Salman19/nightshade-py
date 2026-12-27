"""Nightshade-Py: keyed provenance fingerprints for Python code."""

from .keys import InvalidKey, commitment, generate_key
from .watermark import SourceError, detect, detect_many, embed, equivalent

__version__ = "1.0.0"

__all__ = [
    "InvalidKey",
    "SourceError",
    "__version__",
    "commitment",
    "detect",
    "detect_many",
    "embed",
    "equivalent",
    "generate_key",
]
