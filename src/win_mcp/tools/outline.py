"""文件结构大纲提取（Python AST + Rust / Markdown / JS/TS / C# / PowerShell / 通用规则）。"""

from __future__ import annotations

import ast
import re


_JS_CONTROL_KEYWORDS = frozenset(
    {"if", "for", "while", "switch", "catch", "return", "else", "try", "new", "throw"}
)
_CS_CONTROL_KEYWORDS = frozenset(
    {"if", "for", "foreach", "while", "switch", "catch", "using", "lock", "return", "new"}
)


def _clip_outline_line(line: str, limit: int = 200) -> str:
    return line if len(line) <= limit else line[: limit - 1] + "…"


def _format_py_signature(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
    try:
        args_str = ast.unparse(node.args)
    except Exception:
        args_str = "..."
    ret = ""
    if node.returns is not None:
        try:
            ret = f" -> {ast.unparse(node.returns)}"
        except Exception:
            ret = ""
    sig = f"{prefix} {node.name}({args_str}){ret}"
    if len(sig) > 160:
        arg_names = [a.arg for a in node.args.posonlyargs + node.args.args]
        if node.args.vararg:
            arg_names.append(f"*{node.args.vararg.arg}")
        arg_names.extend(a.arg for a in node.args.kwonlyargs)
        if node.args.kwarg:
            arg_names.append(f"**{node.args.kwarg.arg}")
        sig = f"{prefix} {node.name}({', '.join(arg_names)})"
    return sig


def _outline_python_ast(text: str) -> list[tuple[int, str]] | None:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None

    items: list[tuple[int, str]] = []

    def _visit_body(body: list[ast.stmt], indent: int) -> None:
        pad = "  " * indent
        for node in body:
            if isinstance(node, ast.ClassDef):
                bases = ""
                if node.bases:
                    try:
                        bases = f"({', '.join(ast.unparse(b) for b in node.bases)})"
                    except Exception:
                        bases = "(...)"
                end_ln = getattr(node, "end_lineno", node.lineno) or node.lineno
                items.append((node.lineno, f"{pad}L{node.lineno}-{end_ln}: class {node.name}{bases}"))
                _visit_body(node.body, indent + 1)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                end_ln = getattr(node, "end_lineno", node.lineno) or node.lineno
                sig = _format_py_signature(node)
                items.append((node.lineno, f"{pad}L{node.lineno}-{end_ln}: {sig}"))

    _visit_body(tree.body, 0)
    return items


def _outline_markdown(lines: list[str]) -> list[tuple[int, str]]:
    items: list[tuple[int, str]] = []
    in_fence = False
    fence_char = ""
    for idx, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        if stripped.startswith("```") or stripped.startswith("~~~"):
            marker = stripped[:3]
            if not in_fence:
                in_fence = True
                fence_char = marker
            elif marker == fence_char:
                in_fence = False
                fence_char = ""
            continue
        if in_fence:
            continue
        m = re.match(r"^(#{1,6})\s+(.+?)\s*#*$", stripped)
        if m:
            items.append((idx, f"L{idx}: {m.group(1)} {m.group(2)}"))
    return items


def _outline_js_ts(lines: list[str]) -> list[tuple[int, str]]:
    items: list[tuple[int, str]] = []
    decl_re = re.compile(
        r"^(?:export\s+(?:default\s+)?)?(?:declare\s+)?(?:abstract\s+)?"
        r"(?:async\s+)?(class|interface|type|enum|function\*?)\s+([A-Za-z_$][\w$]*)"
    )
    arrow_re = re.compile(
        r"^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>"
    )
    method_re = re.compile(
        r"^(?:(?:public|private|protected|static|readonly|async|override|get|set)\s+)*"
        r"([A-Za-z_$][\w$]*)\s*(?:<[^>{]+>)?\s*\([^;]*\)\s*(?::\s*[^{;]+)?\s*\{"
    )
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("*"):
            continue
        if decl_re.match(stripped) or arrow_re.match(stripped):
            sig = stripped.rstrip("{").strip()
            items.append((idx, f"L{idx}: {sig}"))
            continue
        indent = len(raw) - len(raw.lstrip(" \t"))
        if indent > 0:
            m = method_re.match(stripped)
            if m and m.group(1) not in _JS_CONTROL_KEYWORDS:
                sig = stripped.rstrip("{").strip()
                items.append((idx, f"  L{idx}: {sig}"))
    return items


def _outline_csharp(lines: list[str]) -> list[tuple[int, str]]:
    items: list[tuple[int, str]] = []
    type_re = re.compile(
        r"^(?:(?:public|private|protected|internal|static|sealed|abstract|partial|file|readonly|record)\s+)*"
        r"(namespace|class|struct|interface|record|enum)\s+([A-Za-z_]\w*)"
    )
    method_re = re.compile(
        r"^(?:(?:public|private|protected|internal|static|virtual|override|abstract|async|sealed|extern|unsafe|new|partial)\s+)+"
        r"[\w<>\[\]?.,\s]+\s+([A-Za-z_]\w*)\s*(?:<[^>]+>)?\s*\([^;]*\)\s*(?:where\s+[^{]+)?\s*(?:\{|=>)"
    )
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("["):
            continue
        if type_re.match(stripped):
            sig = stripped.rstrip("{").strip()
            items.append((idx, f"L{idx}: {sig}"))
            continue
        m = method_re.match(stripped)
        if m and m.group(1) not in _CS_CONTROL_KEYWORDS:
            sig = stripped.rstrip("{").strip()
            items.append((idx, f"  L{idx}: {sig}"))
    return items


def _outline_powershell(lines: list[str]) -> list[tuple[int, str]]:
    items: list[tuple[int, str]] = []
    ps_re = re.compile(r"^(function|filter|workflow|class|enum)\s+([A-Za-z_][\w:-]*)", re.IGNORECASE)
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if ps_re.match(stripped):
            sig = stripped.rstrip("{").strip()
            items.append((idx, f"L{idx}: {sig}"))
    return items


def _outline_rust(lines: list[str]) -> list[tuple[int, str]]:
    items: list[tuple[int, str]] = []
    decl_re = re.compile(
        r"^(?:pub(?:\([^)]*\))?\s+)?"
        r"(?:default\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?"
        r'(?:extern\s+(?:"[^"]*"\s+)?)?'
        r"(?:(fn|struct|enum|trait|union|mod|type|static|const)\s+[A-Za-z_]\w*"
        r"|impl(?:\s*<[^>]*>)?\s+\S+"
        r"|macro_rules!\s+[A-Za-z_]\w*)"
    )
    block_comment_depth = 0
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped:
            continue
        if block_comment_depth > 0:
            block_comment_depth += stripped.count("/*") - stripped.count("*/")
            block_comment_depth = max(0, block_comment_depth)
            continue
        if stripped.startswith("//"):
            continue
        if stripped.startswith("/*"):
            block_comment_depth = max(0, stripped.count("/*") - stripped.count("*/"))
            continue
        if decl_re.match(stripped):
            sig = stripped.rstrip("{").strip()
            indent_chars = len(raw) - len(raw.lstrip(" \t"))
            pad = "  " if indent_chars > 0 else ""
            items.append((idx, f"{pad}L{idx}: {sig}"))
    return items


def _outline_generic(lines: list[str]) -> list[tuple[int, str]]:
    items: list[tuple[int, str]] = []
    gen_re = re.compile(
        r"^(?:export\s+)?(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?"
        r"(?:def|class|struct|enum|trait|impl|interface|func|fn|function|type|module)\s+"
        r"[A-Za-z_][\w.:<>]*"
    )
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if gen_re.match(stripped):
            sig = stripped.rstrip("{:").strip()
            pad = "  " if (len(raw) - len(raw.lstrip(" \t"))) > 0 else ""
            items.append((idx, f"{pad}L{idx}: {sig}"))
    return items


def extract_outline(
    text: str,
    suffix: str,
    *,
    start_line: int = 1,
    end_line: int | None = None,
    char_budget: int | None = None,
) -> tuple[str, bool]:
    ext = suffix.lower()
    lines = text.split("\n")
    items: list[tuple[int, str]] | None = None

    if ext in {".py", ".pyi"}:
        items = _outline_python_ast(text)
    elif ext == ".rs":
        items = _outline_rust(lines)
    elif ext in {".md", ".markdown"}:
        items = _outline_markdown(lines)
    elif ext in {".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"}:
        items = _outline_js_ts(lines)
    elif ext == ".cs":
        items = _outline_csharp(lines)
    elif ext in {".ps1", ".psm1", ".psd1"}:
        items = _outline_powershell(lines)

    if items is None:
        items = _outline_generic(lines)

    filtered = [
        _clip_outline_line(entry_text)
        for ln, entry_text in items
        if ln >= start_line and (end_line is None or ln <= end_line)
    ]

    if char_budget is None:
        return "\n".join(filtered), False

    selected: list[str] = []
    used = 0
    truncated = False
    for entry in filtered:
        added = len(entry) if not selected else 1 + len(entry)
        if used + added <= char_budget:
            selected.append(entry)
            used += added
        else:
            truncated = True
            break

    return "\n".join(selected), truncated
