import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCAN_DIRS = [ROOT / "src", ROOT / "tests"]
EXTS = {".h", ".hpp", ".c", ".cpp", ".asm", ".wat"}

XOR_OP_RE = re.compile(r"\^=|\^")
XOR_MNEMONIC_RE = re.compile(r"\b(?:xor|pxor|vpxor|xorps|xorpd|i32\.xor|i64\.xor)\b", re.IGNORECASE)

violations = []

for base in SCAN_DIRS:
    if not base.exists():
        continue
    for path in sorted(base.rglob("*")):
        if path.suffix.lower() not in EXTS or not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(ROOT)
        for lineno, line in enumerate(text.splitlines(), 1):
            if path.suffix.lower() in {".h", ".hpp", ".c", ".cpp"}:
                stripped = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
                if "//" in stripped or "/*" in stripped or "*/" in stripped:
                    violations.append(f"{rel}:{lineno}: comment token found")
                if XOR_OP_RE.search(stripped):
                    violations.append(f"{rel}:{lineno}: XOR operator '^' found")
                if re.search(r"\bxor\b|\bxor_eq\b", stripped, re.IGNORECASE):
                    violations.append(f"{rel}:{lineno}: XOR keyword found")
            elif path.suffix.lower() == ".asm":
                if ";" in line:
                    violations.append(f"{rel}:{lineno}: ASM comment ';' found")
                if XOR_MNEMONIC_RE.search(line) or XOR_OP_RE.search(line):
                    violations.append(f"{rel}:{lineno}: XOR mnemonic/operator found")
            elif path.suffix.lower() == ".wat":
                if ";" in line:
                    violations.append(f"{rel}:{lineno}: WAT comment ';' found")
                if XOR_MNEMONIC_RE.search(line) or XOR_OP_RE.search(line):
                    violations.append(f"{rel}:{lineno}: WAT XOR instruction found")

if violations:
    print("AUDIT FAILED:")
    for v in violations:
        print(" ", v)
    sys.exit(1)

print("AUDIT PASSED: 0 comments and 0 XOR operators/instructions across all src/ and tests/ files.")
