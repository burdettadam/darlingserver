"""Configure the actual protected legacy selector without opening an installation."""
from pathlib import Path
import subprocess
import sys
import tempfile

module = Path(__file__).resolve().parents[2] / "cmake/ProtectedLegacy.cmake"
pins = dict(ROOT="/opt/installation", ID="0123456789abcdef" * 2, SHA256="0123456789abcdef" * 4)


def configure(work, ok, compose="", managed="ON", enroll=False, **values):
    variables = {"DARLING_COMPOSEFS_INSTALLATION_ROOT": compose,
                 "DARLING_MANAGED_PATH_STAT": managed,
                 "DARLING_LEGACY_GENERATION_ROOT": values.get("ROOT", ""),
                 "DARLING_LEGACY_GENERATION_ID": values.get("ID", ""),
                 "DARLING_LEGACY_MANIFEST_SHA256": values.get("SHA256", "")}
    if enroll:
        variables["DARLING_LEGACY_SUPERVISOR_ENROLLMENT"] = "ON"
    result = subprocess.run([sys.argv[1], *[f"-D{k}={v}" for k, v in variables.items()], "-P", str(module)],
                            cwd=work, capture_output=True, text=True, timeout=10)
    if (result.returncode == 0) != ok:
        raise RuntimeError(f"Unexpected selector outcome for {variables}: {result.stderr}")
    if ok:
        header = (work / "internal-include/darlingserver/protected-legacy.hpp").read_text()
        digest = "".join(f"0x{part:02x}," for part in bytes.fromhex(values.get("SHA256", "")))
        if (f"#define DARLING_LEGACY_SUPERVISOR_ENROLLMENT {int(enroll)}" not in header or
                'root[] = "' + values.get("ROOT", "") + '";' not in header or
                'return {"' + values.get("ID", "") + '", {' + digest + '}};' not in header):
            raise RuntimeError("Incorrect generated selection")


with tempfile.TemporaryDirectory() as work:
    work = Path(work)
    configure(work, True, managed="OFF")
    configure(work, True, compose="/opt/composefs")
    configure(work, True, **pins)
    configure(work, True, enroll=True, **pins)
    configure(work, False, enroll=True)
    configure(work, False, enroll=True, compose="/opt/composefs")
    configure(work, False, enroll=True, **{**pins, "SHA256": ""})
    configure(work, False, compose="/opt/composefs", **pins)
    configure(work, False, managed="OFF", **pins)
    for key, invalid in {
            "ROOT": ["", "relative", "/", "/opt/../tree", "/a//b", "/opt/", '/a"b'],
            "ID": ["", "a" * 31, "A" * 32],
            "SHA256": ["", "0" * 64, "f" * 63, "g" * 64]}.items():
        for value in invalid:
            configure(work, False, **{**pins, key: value})
    configure(work, True, managed="OFF")
print("PASS protected legacy build selection")
