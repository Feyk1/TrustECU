"""Small serial line pump used by watch and by the future dashboard (B03)."""


def iter_lines(transport, timeout=0.5):
    while True:
        line = transport.read_line(timeout)
        if line:
            yield line
