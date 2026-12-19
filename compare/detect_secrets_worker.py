"""Runs detect-secrets for tools.go. README.md describes the protocol.

Arguments: the directory of a detect-secrets checkout.
"""
import io
import json
import logging
import re
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])

from detect_secrets.__version__ import VERSION  # noqa: E402
from detect_secrets.core import scan  # noqa: E402
from detect_secrets.settings import default_settings  # noqa: E402

# They look at the name of the file only, and there is no file.
FILE_FILTERS = (
    'detect_secrets.filters.common.is_invalid_file',
    'detect_secrets.filters.heuristic.is_non_text_file',
    'detect_secrets.filters.heuristic.is_lock_file',
    'detect_secrets.filters.heuristic.is_swagger_file',
)


class TextFile(io.StringIO):
    name = 'input'


def redact(text):
    # scan_file is what a scan of a file runs. It opens the file by itself.
    scan.open = lambda _: TextFile(text, newline=None)
    found = {s.secret_value for s in scan.scan_file(TextFile.name) if s.secret_value}
    if not found:
        return text
    longest_first = sorted(found, key=len, reverse=True)
    return re.sub('|'.join(map(re.escape, longest_first)), '[REDACTED]', text)


def answer(text):
    start = time.perf_counter_ns()
    try:
        result = {'out': redact(text)}
    except Exception as e:
        result = {'err': type(e).__name__}  # the message could quote the text
    result['ns'] = time.perf_counter_ns() - start
    return result


def main():
    logging.disable(logging.CRITICAL)
    with default_settings() as settings:
        settings.disable_filters(*FILE_FILTERS)
        redact('password = "warm-up"')
        print(json.dumps({'ready': True, 'version': VERSION}), flush=True)
        for line in sys.stdin:
            print(json.dumps(answer(json.loads(line))), flush=True)


main()
