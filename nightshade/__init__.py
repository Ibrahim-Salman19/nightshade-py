"""Nightshade-Py: keyed provenance fingerprints for Python code."""

from .detection import detect, detect_many, trace
from .keys import InvalidKey, commitment, generate_key, recipient_key
from .matching import Original
from .text import SourceError
from .watermark import embed, equivalent

__version__ = "1.0.0"

__all__ = [
    "InvalidKey",
    "Original",
    "SourceError",
    "__version__",
    "commitment",
    "detect",
    "detect_many",
    "embed",
    "equivalent",
    "generate_key",
    "recipient_key",
    "trace",
]
