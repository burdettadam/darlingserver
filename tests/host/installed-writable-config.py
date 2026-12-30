"""Check the installed writer selection without opening a native store."""
from pathlib import Path
import subprocess
import sys
import tempfile

module = Path(__file__).resolve().parents[2] / "cmake/InstalledWritable.cmake"
pins = dict(INVENTORY_SHA256="12" * 32, PRIVATE_PARENT="/srv/guest/private",
            STORE_PARENT="/srv/records", STORE="guest", WRITER_UID=61001,
            WRITER_GID=61002, SEARCH_UID=501, SEARCH_GID=20)


def configure(work, expected, supervised=True, **values):
    args = [sys.argv[1], "-DDARLING_COMPOSEFS_INSTALLATION_ROOT=/srv/image",
            f"-DDARLING_COMPOSEFS_EXEC_SUPERVISOR={int(supervised)}"]
    args.extend(f"-DDARLING_WRITABLE_{k}={v}" for k, v in values.items())
    result = subprocess.run([*args, "-P", str(module)], cwd=work, capture_output=True)
    if (result.returncode == 0) != expected:
        raise RuntimeError((values, result.stderr))
    if expected:
        header = (work / "internal-include/darlingserver/installed-writable.hpp").read_text()
        if f"selected = {int(bool(values))};" not in header:
            raise RuntimeError("Incorrect writable selection")


with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    configure(work, True)
    configure(work, True, **pins)
    configure(work, False, supervised=False, **pins)
    for field, invalid in dict(INVENTORY_SHA256="0" * 64, PRIVATE_PARENT="/srv/../x",
                               STORE_PARENT="relative", STORE="..", WRITER_UID=0,
                               WRITER_GID=4294967295, SEARCH_UID="01", SEARCH_GID="").items():
        configure(work, False, **{**pins, field: invalid})
