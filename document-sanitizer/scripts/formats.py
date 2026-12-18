"""Strict, bounded conversion into a common Markdown representation."""

import io
import re
import zipfile
from datetime import date, time
from pathlib import PurePosixPath

from defusedxml import ElementTree as XML


class Stop(Exception):
    """Only constant reason codes may be exposed to callers."""


def require(condition, code):
    if not condition:
        raise Stop(code)


def literal(text):
    return text.replace("|", r"\|").replace("\n", " ").replace("\r", " ")


def table(rows):
    require(rows and rows[0] and all(len(r) == len(rows[0]) for r in rows), "IRREGULAR_TABLE")
    lines = ["| " + " | ".join(literal(v) for v in row) + " |" for row in rows]
    lines.insert(1, "| " + " | ".join(["---"] * len(rows[0])) + " |")
    return "\n".join(lines)


def name(node):
    return node.tag.rsplit("}", 1)[-1]


def office(data, ext):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        items = z.infolist()
        require(len(items) <= 1500 and sum(i.file_size for i in items) <= 32_000_000, "ZIP_LIMIT")
        seen = set()
        for item in items:
            path = item.filename.lower()
            require(
                not path.startswith("/")
                and ".." not in PurePosixPath(path).parts
                and "\\" not in path
                and path not in seen
                and not item.flag_bits & 1,
                "INVALID_PACKAGE",
            )
            seen.add(path)
            require(
                not re.search(
                    r"(?:^|/)(?:media|embeddings|activex|drawings|charts|externalLinks|"
                    r"pivotTables|printerSettings|customXml/item[0-9]+\.bin)(/|$)|"
                    r"vbaProject|comments|threadedcomment|\.bin$",
                    path,
                    re.IGNORECASE,
                ),
                "ATTACHED_CONTENT",
            )
            if path.endswith(".rels"):
                for link in XML.fromstring(z.read(item)):
                    require(
                        link.get("TargetMode", "").lower() != "external"
                        and not re.match(r"(?i)(?:[a-z]+:|//)", link.get("Target", "")),
                        "EXTERNAL_LINK",
                    )
            if ext == ".docx" and re.match(
                r"word/(?:header|footer|footnotes|endnotes).*xml$", path
            ):
                raise Stop("AUXILIARY_CONTENT")
            if ext == ".xlsx" and path.startswith("xl/worksheets/") and path.endswith(".xml"):
                for _, node in XML.iterparse(io.BytesIO(z.read(item))):
                    tag = name(node)
                    require(
                        tag
                        not in {
                            "f",
                            "mergeCell",
                            "hyperlink",
                            "drawing",
                            "oleObject",
                            "legacyDrawing",
                            "autoFilter",
                            "control",
                            "extLst",
                        }
                        and node.get("hidden", "0") not in {"1", "true"}
                        and node.get("zeroHeight", "0") not in {"1", "true"},
                        "COMPLEX_SHEET",
                    )
                    if tag == "c":
                        require(
                            re.fullmatch(r"[A-Z]{1,2}[1-9]\d{0,4}", node.get("r", "")),
                            "SHEET_LIMIT",
                        )
                    node.clear()
        if ext == ".docx":
            return word(XML.fromstring(z.read("word/document.xml")))
        require("xl/workbook.xml" in seen, "FORMAT_MISMATCH")
    return excel(data)


def word(root):
    ns = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
    body = root.find(ns + "body")
    require(body is not None, "FORMAT_MISMATCH")
    forbidden = {
        "drawing",
        "object",
        "pict",
        "txbxContent",
        "ins",
        "del",
        "moveFrom",
        "moveTo",
        "vanish",
        "webHidden",
        "fldSimple",
        "fldChar",
        "instrText",
        "sdt",
        "hyperlink",
        "vMerge",
        "hMerge",
        "gridSpan",
        "altChunk",
        "AlternateContent",
        "sym",
        "commentRangeStart",
        "footnoteReference",
        "endnoteReference",
        "oMath",
        "numPr",
    }
    for n in body.iter():
        require(name(n) not in forbidden and not name(n).endswith("Change"), "COMPLEX_WORD")

    def paragraph(p):
        value = "".join(
            (x.text or "")
            if x.tag == ns + "t"
            else {"tab": "\t", "br": "\n", "cr": "\n", "noBreakHyphen": "‑"}.get(name(x), "")
            for x in p.iter()
        )
        style = p.find(ns + "pPr/" + ns + "pStyle")
        if style is not None:
            heading = re.fullmatch(
                r"(?:heading|标题)([1-6])", style.get(ns + "val", ""), re.IGNORECASE
            )
            if heading:
                value = "#" * int(heading[1]) + " " + value
        return value

    out = []
    for n in body:
        if n.tag == ns + "p":
            out.append(paragraph(n))
        elif n.tag == ns + "tbl":
            require(len(list(n.iter(ns + "tbl"))) == 1, "NESTED_TABLE")
            out.append(
                table(
                    [
                        [
                            " ".join(paragraph(p) for p in c.findall(ns + "p"))
                            for c in row.findall(ns + "tc")
                        ]
                        for row in n.findall(ns + "tr")
                    ]
                )
            )
        else:
            require(n.tag == ns + "sectPr", "COMPLEX_WORD")
    return "\n\n".join(out)


def excel(data):
    import openpyxl

    book = openpyxl.load_workbook(io.BytesIO(data), read_only=True, keep_links=False)
    try:
        require(len(book.worksheets) == len(book.sheetnames) <= 32, "COMPLEX_SHEET")
        parts, count = [], 0
        for index, sheet in enumerate(book, 1):
            require(sheet.sheet_state == "visible", "HIDDEN_SHEET")
            sheet.reset_dimensions()
            rows, width = [], 0
            for row in sheet.iter_rows():
                width = max(width, len(row))
                require(
                    width <= 128 and len(rows) < 10000 and count + (len(rows) + 1) * width <= 50000,
                    "SHEET_LIMIT",
                )
                values = []
                for cell in row:
                    require(cell.data_type not in {"f", "e"}, "COMPLEX_SHEET")
                    value = cell.value
                    if isinstance(value, (date, time)):
                        value = value.isoformat()
                    elif isinstance(value, (int, float)) and not isinstance(value, bool):
                        require(cell.number_format in {"General", "0", "@"}, "CUSTOM_NUMBER_FORMAT")
                    values.append("" if value is None else str(value))
                rows.append(values)
            if width:
                count += len(rows) * width
                parts.extend(
                    [f"## 工作表 {index}", table([row + [""] * (width - len(row)) for row in rows])]
                )
        return "\n\n".join(parts)
    finally:
        book.close()


def pdf(data):
    import pdfplumber
    from pdfminer.pdftypes import resolve1

    require(data.startswith(b"%PDF-"), "FORMAT_MISMATCH")
    with pdfplumber.open(io.BytesIO(data)) as doc:
        require(
            not doc.doc.encryption
            and not any(
                k in doc.doc.catalog
                for k in ("AcroForm", "OpenAction", "AA", "OCProperties", "Names", "Collection")
            ),
            "COMPLEX_PDF",
        )
        require(0 < len(doc.pages) <= 150, "PDF_LIMIT")
        out = []
        for page in doc.pages:
            require(
                not page.images
                and not page.annots
                and not page.rotation
                and not resolve1(page.page_obj.attrs.get("AA")),
                "COMPLEX_PDF",
            )
            require(
                len(page.chars) <= 30000
                and all(
                    c["upright"]
                    and c["size"] > 0
                    and c["x0"] >= -1
                    and c["x1"] <= page.width + 1
                    and c["top"] >= -1
                    and c["bottom"] <= page.height + 1
                    for c in page.chars
                ),
                "PDF_LAYOUT",
            )
            require(
                not re.search(
                    rb"(?<!\d)[37]\s+Tr\b",
                    b" ".join(resolve1(stream).get_data() for stream in page.page_obj.contents),
                ),
                "HIDDEN_PDF_TEXT",
            )
            text = page.extract_text()
            require(text.strip() and "(cid:" not in text, "UNREADABLE_PDF")
            require(len(page.edges) <= 1000, "PDF_LAYOUT")
            tables = page.find_tables()
            if tables:
                require(
                    len(tables) == 1 and not page.outside_bbox(tables[0].bbox).chars, "PDF_LAYOUT"
                )
                cells = tables[0].extract()
                require(all(v is not None for row in cells for v in row), "IRREGULAR_TABLE")
                text = table(cells)
            else:
                require(not page.lines and not page.rects and not page.curves, "PDF_LAYOUT")
                require(not re.search(r"\S {5,}\S", text), "PDF_LAYOUT")
            out.append(text)
            page.close()
        return "\n\n".join(out)


def check_text(text):
    require(0 < len(text) <= 400000 and text.strip(), "TEXT_LIMIT")
    require(
        not re.search(
            r"[\x00-\x08\x0b\x0c\x0e-\x1f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\ufffd]", text
        ),
        "UNSAFE_TEXT",
    )
    token = r"\[(?:[A-Z][A-Z0-9]*_\d{3,}|REDACTED)\]"
    # Adjacent tokens are not reference links. Keep the outer brackets for link checks.
    markup = re.sub(token + r"(?:\s*" + token + r")+", "[TOKENS]", text)
    require(
        not re.search(
            r"(?i)<[!/?a-z]|!\[|\]\s*[(\[]|^\s*\[[^\n]+\]:|(?:javascript|data):|"
            r"^---\s*\n.*?^---\s*$",
            markup,
            re.MULTILINE,
        ),
        "ACTIVE_MARKDOWN",
    )


def parse(data, ext):
    try:
        if ext in {".md", ".txt"}:
            text = data.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
            require(not (ext == ".md" and text.startswith("---\n")), "FRONT_MATTER")
        elif ext in {".docx", ".xlsx"}:
            text = office(data, ext)
        elif ext == ".pdf":
            text = pdf(data)
        else:
            raise Stop("UNSUPPORTED_FORMAT")
        check_text(text)
        return text
    except Stop:
        raise
    except Exception:  # noqa: BLE001 - do not expose document fragments in errors
        raise Stop("PARSE_FAILED") from None
