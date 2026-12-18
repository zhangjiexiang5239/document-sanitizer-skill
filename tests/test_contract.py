import sys
import tempfile
import unittest
from io import BytesIO
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "document-sanitizer"
sys.path[:0] = [str(SKILL / "tests"), str(SKILL / "scripts")]
from docx import Document
from engine import Policy, batches, evidence, packet, transform
from formats import Stop, check_text, parse
from openpyxl import Workbook
from reportlab.pdfgen.canvas import Canvas
from smoke import Demo, encode


class Formats(unittest.TestCase):
    def test_word_runs_and_table(self):
        doc = Document()
        doc.add_heading("合同", level=1)
        para = doc.add_paragraph("负责人：王")
        para.add_run("明").bold = True
        tab = doc.add_table(rows=2, cols=2)
        tab.cell(0, 0).text = "类型"
        tab.cell(1, 1).text = "甲方"
        f = BytesIO()
        doc.save(f)
        md = parse(f.getvalue(), ".docx")
        self.assertIn("负责人：王明", md)
        self.assertIn("| --- | --- |", md)
        self.assertIn("# 合同", md)
        doc.sections[0].header.paragraphs[0].text = "敏感"
        f = BytesIO()
        doc.save(f)
        with self.assertRaisesRegex(Stop, "AUXILIARY"):
            parse(f.getvalue(), ".docx")

    def test_sheet(self):
        book = Workbook()
        sheet = book.active
        sheet.append(["甲方", "金额"])
        sheet.append(["甲公司", 23])
        book.create_sheet("隐藏")

        def read():
            f = BytesIO()
            book.save(f)
            return parse(f.getvalue(), ".xlsx")

        self.assertIn("| 甲公司 | 23 |", read())
        book["隐藏"].sheet_state = "hidden"
        with self.assertRaisesRegex(Stop, "HIDDEN"):
            read()
        book["隐藏"].sheet_state = "visible"
        sheet["C2"] = "=B2+1"
        with self.assertRaisesRegex(Stop, "COMPLEX"):
            read()

    def test_pdf(self):
        for hidden in (True, False):
            f = BytesIO()
            c = Canvas(f)
            text = c.beginText(70, 700)
            if hidden:
                text.setTextRenderMode(3)
            text.textLine("Contract C2")
            c.drawText(text)
            c.save()
            if hidden:
                with self.assertRaisesRegex(Stop, "HIDDEN_PDF"):
                    parse(f.getvalue(), ".pdf")
            else:
                self.assertIn("Contract C2", parse(f.getvalue(), ".pdf"))

    def test_conservative_inputs(self):
        for bad in [
            "![图](url)",
            "[内容][id]",
            "[PERSON_001](url)",
            "a\u200bb",
            "[id]: https://example.org",
            "<img src=x>",
        ]:
            with self.assertRaises(Stop):
                check_text(bad)
        check_text("[PERSON_001][ORG_002]\n[REDACTED]")

    def test_synthetic_corpus(self):
        # Controlled references verify conversion, not a model precision benchmark.
        policy = Policy()
        for i in range(50):
            raw = f"项目计划{i}\n负责人：林青\n金额：人民币{300 + i}万元\n日期：2027-03-19\n工号：X{i:03}"
            group = next(batches(raw))
            request = packet(group, 1, "demo")
            answer = {
                "batch_id": request["batch_id"],
                "blocks": [
                    {
                        "block_id": b["block_id"],
                        "review_required": False,
                        "entities": [{"type": "PERSON", "text": "林青", "occurrence": 1}]
                        if "林青" in b["text"]
                        else [],
                    }
                    for b in request["blocks"]
                ],
            }
            result, mapping, stats = transform(
                raw, policy, list(policy.matches(raw)) + evidence(policy, request, answer)
            )
            self.assertEqual(stats["total_matches"], 4)
            for key, value in mapping.items():
                result = result.replace(key, value)
            self.assertEqual(raw, result)


class Pipeline(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = Demo(Path(t.name).resolve())
        self.source = self.d.root / "合同.md"
        self.source.write_text(
            "负责人：林青13812340000\n确认人：林青\n合同编号 HT-2026-001\n", encoding="utf8"
        )
        self.call = self.d.call

    def start(self):
        return self.call("start", "--input", self.source.name)["task_id"]

    def convert(self):
        return self.d.convert(self.source.name, {"林青": "PERSON"})["task_id"]

    def test_repeated_and_grants(self):
        task = self.convert()
        folder = self.d.folder(task)
        self.assertFalse((folder / "work").exists())
        md = (folder / "sanitized.md").read_bytes()
        self.assertEqual(md.count(b"[PERSON_001]"), 2)
        self.assertIn(b"[PERSON_001][CONTACT_001]", md)
        self.assertNotIn("林青".encode(), (folder / "report.json").read_bytes())
        grant = self.d.grant(task, md, "export", "partner")
        self.assertTrue(
            self.call(
                "validate", task, "--recipient", "partner", "--input", self.source.name, grant=grant
            )["export_allowed"]
        )
        self.assertFalse(
            self.call(
                "validate", task, "--recipient", "other", "--input", self.source.name, grant=grant
            )["export_allowed"]
        )
        self.assertEqual(self.call("list")["tasks"][0]["task_id"], task)
        raw = b"[PERSON_001][CONTACT_001] [ORG_999]"
        (self.d.root / "result.md").write_bytes(raw)

        def restore(g, ok):
            return self.call("restore", task, "--result", "result.md", grant=g, success=ok)

        restore("", False)
        restore(self.d.grant(task, raw + b"x"), False)
        restore(self.d.grant("task_other", raw), False)
        grant = self.d.grant(task, raw)
        restored = restore(grant, True)
        self.assertIn("UNRESOLVED_TOKEN", restored["warnings"])
        self.assertEqual(
            (self.d.root / restored["file"]).read_bytes(), "林青13812340000 [ORG_999]".encode()
        )
        (folder / "mapping.enc").write_bytes(b"x" * 42)
        self.assertIn("INVALID_MAPPING", restore(grant, False)["warnings"])

    def test_no_key_and_tampering(self):
        del self.d.env["DS_KEY_FILE"]
        task = self.convert()
        folder = self.d.folder(task)
        self.assertFalse((folder / "mapping.enc").exists())
        (folder / "sanitized.md").write_text("substitute")
        self.assertIn("ARTIFACT_CHANGED", self.call("validate", task, success=False)["warnings"])

    def test_changed_original_after_conversion(self):
        task = self.convert()
        md = (self.d.folder(task) / "sanitized.md").read_bytes()
        grant = self.d.grant(task, md, "export", "partner")
        self.assertFalse(
            self.call("validate", task, "--recipient", "partner", grant=grant)["export_allowed"]
        )
        self.source.write_text("different source")
        self.assertIn(
            "INPUT_CHANGED",
            self.call("validate", task, "--input", self.source.name, success=False)["warnings"],
        )

    def test_example_docx(self):
        source = ROOT / "examples" / "虚构项目建设合同.docx"
        (self.d.root / source.name).write_bytes(source.read_bytes())
        info = self.d.convert(
            source.name,
            {
                "北澜示例航空有限公司": "ORG",
                "青屿示例科技有限公司": "ORG",
                "星湖维修平台建设项目": "PROJECT",
                "林青": "PERSON",
            },
        )
        text = (self.d.folder(info["task_id"]) / "sanitized.md").read_text()
        self.assertEqual(text.count("[PERSON_001]"), 2)
        self.assertEqual(info["statistics"]["unique_entities"], 6)
        self.assertEqual(info["statistics"]["total_matches"], 7)
        self.assertIn("12个月", text)
        self.assertNotIn("397", text)

    def test_account_binding(self):
        task = self.convert()
        self.d.env["DS_ACCOUNT"] = "other"
        self.assertFalse(self.call("list")["tasks"])
        self.assertIn("INVALID_TASK_RECORD", self.call("validate", task, success=False)["warnings"])

    def test_untrusted_source(self):
        for val in ("[PERSON_001]", "密码：示例测试值", "![](https://sample.invalid)"):
            self.source.write_text(val, encoding="utf8")
            info = self.call("start", "--input", self.source.name, success=False)
            self.assertEqual(info["status"], "blocked")
            self.assertNotIn(val, str(info))
        (self.d.root / "link.md").symlink_to(self.source)
        for bad in ["../test-key", "link.md"]:
            self.assertIn(
                "OUTSIDE_INPUT", self.call("start", "--input", bad, success=False)["warnings"]
            )
        self.d.env["DS_PRIVATE_MODEL"] = "0"
        self.assertIn(
            "PRIVATE_ROUTE_REQUIRED",
            self.call("start", "--input", self.source.name, success=False)["warnings"],
        )

    def test_review_and_changed_source(self):
        task = self.start()
        reply = self.d.respond(task, {})
        reply["blocks"][0]["review_required"] = True
        self.assertEqual(
            self.call("submit", task, reply=reply, success=False)["status"], "review_required"
        )
        self.assertFalse((self.d.folder(task) / "work").exists())
        task = self.start()
        self.source.write_text("changed")
        self.assertIn("INPUT_CHANGED", self.call("next", task, success=False)["warnings"])

    def test_extra_terms_and_irreversible(self):
        self.source.write_text(
            "代号：橙岛\n银行账号：6222000011113333444\n邮箱：u@example.com", encoding="utf8"
        )
        (self.d.root / "terms.json").write_bytes(encode(["橙岛"]))
        r = self.d.convert(self.source.name, {}, "--terms", "terms.json", "--no-restore")
        folder = self.d.folder(r["task_id"])
        self.assertFalse((folder / "mapping.enc").exists())
        txt = (folder / "sanitized.md").read_text()
        for part in ["[CUSTOM_001]", "[REDACTED]", "[CONTACT_001]"]:
            self.assertIn(part, txt)

    def test_batch_coverage_retry(self):
        self.source.write_text("项目负责人：林青\n" * 43, encoding="utf8")
        task = self.start()
        reply = self.d.respond(task, {"林青": "PERSON"})
        self.assertIn("INCOMPLETE_BATCHES", self.call("finish", task)["warnings"])
        for reason in ("MISSING_BLOCK", "ENTITY_NOT_FOUND"):
            bad = self.d.respond(task, {"林青": "PERSON"})
            if reason.startswith("MISSING"):
                bad["blocks"].pop()
            else:
                bad["blocks"][0]["entities"][0]["text"] = "赵六"
            self.assertIn(reason, self.call("submit", task, reply=bad, success=False)["warnings"])
        self.call("submit", task, reply=reply)
        self.assertIn(
            "BATCH_MISMATCH", self.call("submit", task, reply=reply, success=False)["warnings"]
        )
        self.call("submit", task, reply=self.d.respond(task, {"林青": "PERSON"}))
        stats = self.call("finish", task)["statistics"]
        self.assertEqual((stats["total_matches"], stats["unique_entities"]), (43, 1))


if __name__ == "__main__":
    unittest.main()
