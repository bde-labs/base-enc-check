import json

MAX_BYTES = 1048576


class InputError(Exception):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def string_text(text):
    if len(text) > MAX_BYTES:
        raise InputError("the string is longer than 1048576 characters")
    return text


def file_text(data):
    if data.endswith(b"\r\n"):
        data = data[:-2]
    elif data.endswith(b"\n"):
        data = data[:-1]
    return data.decode("latin-1")


def read_file(path, opener):
    try:
        with opener(path, "rb") as handle:
            data = handle.read(MAX_BYTES + 3)
    except (OSError, ValueError):
        raise InputError("cannot read the file " + json.dumps(path))
    text = file_text(data)
    if len(text) > MAX_BYTES:
        raise InputError("the file " + json.dumps(path) + " has more than 1048576 bytes before its final line break")
    return text
