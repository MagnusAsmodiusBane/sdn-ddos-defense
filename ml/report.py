"""Helpers for printing experiment results: table cells, and output that also goes to a text file."""
import contextlib
import sys


def cell(values, decimals, percent=False):
    """Mean ± standard deviation over the folds that have a value ('-' if none do)."""
    values = values.dropna() * (100 if percent else 1)
    if values.empty:
        return "-"
    if len(values) == 1:
        return f"{values.mean():.{decimals}f}"
    return f"{values.mean():.{decimals}f} ± {values.std():.{decimals}f}"


class Tee:
    """A stream that writes to several streams, flushing each write so a file keeps up."""

    def __init__(self, *streams):
        self.streams = streams

    def write(self, text):
        for stream in self.streams:
            stream.write(text)
            stream.flush()
        return len(text)

    def flush(self):
        for stream in self.streams:
            stream.flush()

    def __getattr__(self, name):  # anything else (encoding, isatty, ...) as the first stream has it
        return getattr(self.streams[0], name)


@contextlib.contextmanager
def printed_to(path):
    """Inside the block, everything printed also goes to the text file at path, so the
    output outlives the terminal."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f, contextlib.redirect_stdout(Tee(sys.stdout, f)):
        yield
