"""JSON input and output, file hashes, and run directories."""
import hashlib
import json
import math
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path


def read_json(path):
    return json.loads(Path(path).read_text())


def to_jsonable(value):
    """Decimals become strings so that no digit is lost; non-finite floats become strings."""
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, dict):
        return {key: to_jsonable(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [to_jsonable(item) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    return value


def write_json(path, value):
    Path(path).write_text(json.dumps(to_jsonable(value), indent=2, allow_nan=False) + '\n')


def sha256_tree(root, exclude_git=False):
    """SHA-256 of every file below root, keyed by relative path."""
    return {str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(Path(root).rglob('*')) if path.is_file()
            and not (exclude_git and '.git' in path.relative_to(root).parts)}


def new_run_dir(root, path=None):
    """Create a fresh output directory; an existing directory is an error."""
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
    out = Path(path) if path else Path(root) / 'runs' / stamp
    out.mkdir(parents=True, exist_ok=False)
    return out.resolve()
