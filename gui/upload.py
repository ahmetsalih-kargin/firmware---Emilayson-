"""Bounded readers for binary and multipart firmware uploads."""

from email import policy
from email.parser import BytesHeaderParser
import re


CHUNK_SIZE = 128 * 1024
HEADER_LIMIT = 16 * 1024


def chunks(stream, length):
    while length:
        block = stream.read(min(length, CHUNK_SIZE))
        if not block:
            raise ValueError("Incomplete upload")
        length -= len(block)
        yield block


class MultipartReader:
    def __init__(self, stream, length, boundary):
        if not boundary or not re.fullmatch(r"[A-Za-z0-9'()+_,./:=? -]{1,70}", boundary) or boundary.endswith(" "):
            raise ValueError("Invalid multipart boundary")
        self.delimiter = b"--" + boundary.encode("ascii")
        self.blocks = iter(chunks(stream, length))
        self.buffer = bytearray()

    def fill(self, size):
        while len(self.buffer) < size:
            block = next(self.blocks, None)
            if block is None:
                break
            self.buffer.extend(block)

    def line(self, limit):
        while True:
            end = self.buffer.find(b"\r\n")
            if 0 <= end and end + 2 <= limit:
                line = bytes(self.buffer[:end + 2])
                del self.buffer[:end + 2]
                return line
            if len(self.buffer) >= limit:
                raise ValueError("Multipart header too large")
            size = len(self.buffer) + 1
            self.fill(size)
            if len(self.buffer) < size:
                raise ValueError("Incomplete multipart header")

    def copy_part(self, out):
        """Consume one part and its delimiter. Only write the selected file."""
        marker = b"\r\n" + self.delimiter
        while True:
            self.fill(len(marker) + 4)
            pos = self.buffer.find(marker)
            if pos < 0:
                count = len(self.buffer) - len(marker) + 1
                if count <= 0:
                    raise ValueError("Missing closing multipart boundary")
            else:
                end = pos + len(marker)
                self.fill(end + 4)
                suffix = self.buffer[end:end + 4]
                final = suffix == b"--\r\n" or suffix == b"--"
                if final or suffix.startswith(b"\r\n"):
                    if out is not None:
                        out.write(self.buffer[:pos])
                    del self.buffer[:end + (len(suffix) if final else 2)]
                    return final
                count = pos + 2  # boundary-like bytes inside a binary payload
            if out is not None:
                out.write(self.buffer[:count])
            del self.buffer[:count]

    def save_first_file(self, out):
        # A delimiter can start at byte zero or on a new line after a MIME preamble.
        self.buffer.extend(b"\r\n")
        if self.copy_part(None):
            raise ValueError("Missing multipart filename")
        filename = None
        while True:
            headers = bytearray()
            while True:
                line = self.line(HEADER_LIMIT - len(headers))
                if line == b"\r\n":
                    break
                headers.extend(line)
            part = BytesHeaderParser(policy=policy.default).parsebytes(bytes(headers))
            name = part.get_filename() if part.get_content_disposition() == "form-data" else None
            selected = filename is None and bool(name)
            if selected:
                filename = name
            if self.copy_part(out if selected else None):
                break
        # Account for the entire declared body, including a MIME epilogue.
        for _ in self.blocks:
            pass
        if not filename:
            raise ValueError("Missing multipart filename")
        return filename
