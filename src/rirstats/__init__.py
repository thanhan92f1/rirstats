"""Parse and query the RIRs' delegated-extended statistics files."""

from rirstats._version import __version__
from rirstats.dataset import Dataset
from rirstats.model import Record
from rirstats.parser import ParseError, parse_file, parse_lines

__all__ = ["Dataset", "ParseError", "Record", "__version__", "parse_file", "parse_lines"]
