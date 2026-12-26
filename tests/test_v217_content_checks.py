"""2.17 review items 1-4: ClamAV limits, archives side by side, unhealthy engines' votes, hidden active content."""

from __future__ import annotations

import base64
import io
import zipfile
import zlib
from pathlib import Path

import pytest

from backend.app.config import SecurityPolicyConfig
from backend.app.enginepack.shim import ClamdDriver
from backend.app.scanners import clamav_scanner as cs
from backend.app.scanners.base import ScanResult, ScanVerdict
from backend.app.scanners.documents import find_active_content
from backend.app.scanners.registry import discount_unhealthy, scan_file_multi_engine, scan_files_multi_engine
from backend.app.scanners.verdict import FileVerdict, evaluate_scan_results
from backend.app.usb.archives import virtual_folder_names
from backend.app.usb.monitor import collect_selected_files

W = "word/document.xml"


# ------------------------------------------------------------------------------------------------ item 1: ClamAV
def _clam(tmp_path: Path, **kw) -> cs.ClamAvScanner:
    return cs.ClamAvScanner(engine_id=1, name="ClamAV", engine_type="clamav",
                            config={"clamd_conf": str(tmp_path / "clamd.conf")}, **kw)


def _reply(scanner, verdict, threat="", ms=5):
    scanner._scan_via_socket = lambda p: ScanResult(1, "ClamAV", "clamav", verdict, threat_name=threat, duration_ms=ms)


def test_clamav_2gb_file_is_not_scanned_never_clean(tmp_path):
    big = tmp_path / "v.mp4"
    with big.open("wb") as f:
        f.truncate(cs.CLAMAV_MAX_BYTES)  # sparse
    s = _clam(tmp_path)
    _reply(s, ScanVerdict.CLEAN)
    r = s.scan_with_limits(big)
    assert r.verdict == ScanVerdict.SKIPPED_OVERSIZE
    d = evaluate_scan_results([r], SecurityPolicyConfig())
    assert d.verdict == FileVerdict.UNCOVERED and not d.releasable
    assert _with(s, "block").scan_with_limits(big).verdict == ScanVerdict.ERROR


def _with(s, policy):
    s.oversize_policy = policy
    return s


def test_clamav_limit_alert_is_neither_clean_nor_infected(tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"x")
    s = _clam(tmp_path)
    _reply(s, ScanVerdict.INFECTED, "Heuristics.Limits.Exceeded.MaxFileSize")
    assert s.scan_file(f).verdict == ScanVerdict.SKIPPED_OVERSIZE
    _reply(s, ScanVerdict.INFECTED, "Win.Test.EICAR_HDB-1")
    assert s.scan_file(f).verdict == ScanVerdict.INFECTED


def test_clamav_slow_ok_counts_only_when_clamd_reports_its_limits(tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"x")
    s = _clam(tmp_path)
    _reply(s, ScanVerdict.CLEAN, ms=121_000)
    assert s.scan_file(f).verdict == ScanVerdict.SKIPPED_OVERSIZE
    (tmp_path / "clamd.conf").write_text("MaxThreads 2\nAlertExceedsMax yes\n")
    assert s.scan_file(f).verdict == ScanVerdict.CLEAN
    assert ClamdDriver("/x", conf=str(tmp_path / "clamd.conf")).extra_features() == ["limit_alerts"]
    assert ClamdDriver("/x", conf=str(tmp_path / "none")).extra_features() == []


def test_clamav_recipe_reports_limits():
    text = Path("system/engines/clamav/build.sh").read_text(encoding="utf-8")
    assert "set_opt AlertExceedsMax yes" in text and "set_opt MaxScanTime" in text


# ------------------------------------------------------------------------------------------------ item 2: archives
def test_archives_side_by_side_get_their_own_folders():
    got = virtual_folder_names(["a.zip", "a.rar", "A.tar.gz", "b.zip", "b-extracted", "c.txt", "a.zip.zip"])
    assert len({v.lower() for v in got.values()}) == 5
    assert got["a.zip"] == "a.zip-extracted" and got["a.rar"] == "a.rar-extracted"
    assert got["b.zip"] == "b-extracted-2"
    assert virtual_folder_names(["only.zip"]) == {"only.zip": "only-extracted"}


def test_no_file_disappears_from_archives_with_the_same_name(tmp_path, monkeypatch):
    import tarfile

    from backend.app.usb import archives

    monkeypatch.setattr(archives, "sandbox_root", lambda: tmp_path / "sb")
    monkeypatch.setattr(archives, "FREE_RESERVE", 0)
    u = tmp_path / "usb"
    u.mkdir()
    with zipfile.ZipFile(u / "a.zip", "w") as z:
        z.writestr("p.txt", "ZIP")
    with tarfile.open(u / "a.tar.gz", "w:gz") as t:
        ti = tarfile.TarInfo("p.txt")
        ti.size = 3
        t.addfile(ti, io.BytesIO(b"TAR"))
    missing: list[str] = []
    files = collect_selected_files(u, None, expand_archives=True, allowed_exts=["txt"], quiet=True)
    assert sorted(p.read_bytes() for p, _r, _s in files) == [b"TAR", b"ZIP"]
    assert len({r for _p, r, _s in files}) == 2
    collect_selected_files(u, ["gone.txt"], quiet=True, missing=missing)
    assert missing == ["gone.txt"]


# ------------------------------------------------------------------------------------------------ item 3: votes
class _Fake:
    counted = True

    def __init__(self, i, verdict):
        self.engine_id, self.name, self.engine_type, self.required, self.v = i, f"E{i}", "x", False, verdict

    def scan_with_limits(self, p):
        return ScanResult(self.engine_id, self.name, "x", self.v, required=False)

    def scan_many(self, paths):
        return [self.scan_with_limits(p) for p in paths]


@pytest.mark.parametrize("many", [False, True])
def test_unhealthy_engine_has_no_clean_vote_but_its_alarm_counts(tmp_path, many):
    f = tmp_path / "x"
    f.write_text("x")
    pol = SecurityPolicyConfig(min_clean_verdicts_per_file=1)

    def run(*sc):
        discount_unhealthy(list(sc), [{"id": 1, "healthy": False}, {"id": 2, "healthy": True}])
        res = scan_files_multi_engine([f], list(sc))[0] if many else scan_file_multi_engine(f, list(sc))
        return evaluate_scan_results(res, pol)

    assert run(_Fake(1, ScanVerdict.CLEAN)).verdict == FileVerdict.UNCOVERED
    assert run(_Fake(1, ScanVerdict.CLEAN), _Fake(2, ScanVerdict.CLEAN)).clean_engines == ["E2"]
    assert run(_Fake(1, ScanVerdict.INFECTED), _Fake(2, ScanVerdict.CLEAN)).verdict == FileVerdict.INFECTED


# ------------------------------------------------------------------------------------------------ item 4: documents
JS = b"1 0 << /S /JavaScript /JS (app.alert(1)) >>"


def _pdf(tmp_path, stream, filt, extra=b""):
    p = tmp_path / "t.pdf"
    p.write_bytes(b"%PDF-1.7\n1 0 obj << /Type /ObjStm /N 1 /First 4 " + (b"/Filter " + filt if filt else b"") + extra
                  + b" /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream
                  + b"\nendstream\nendobj\ntrailer<<>>\n%%EOF\n")
    return find_active_content("pdf", p)


def _lzw(data: bytes) -> bytes:
    # 9-bit literals with a clear code often enough that the width never grows
    bits = ""
    for i, b in enumerate(data):
        if i % 200 == 0:
            bits += f"{256:09b}"
        bits += f"{b:09b}"
    bits += f"{257:09b}"
    bits += "0" * (-len(bits) % 8)
    return int(bits, 2).to_bytes(len(bits) // 8, "big")


@pytest.mark.parametrize("stream,filt,extra", [
    (zlib.compress(JS), b"/FlateDecode", b""),
    (zlib.compress(JS), b"/Fl#61teDecode", b""),
    (zlib.compress(JS), b"/FlateDecode", b" /DecodeParms << /Columns 4 >>"),
    (zlib.compress(b"\x02" + JS), b"/FlateDecode", b" /DecodeParms << /Predictor 12 /Columns %d >>" % len(JS)),
    (zlib.compress(JS).hex().encode() + b">", b"[/ASCIIHexDecode /FlateDecode]", b""),
    (base64.a85encode(JS) + b"~>", b"/ASCII85Decode", b""),
    (base64.a85encode(zlib.compress(JS)) + b"~>", b"[ /A85 /Fl ]", b""),
    (_lzw(JS), b"/LZWDecode", b""),
    (bytes([len(JS) - 1]) + JS + b"\x80", b"/RunLengthDecode", b""),
    (JS, b"", b""),
])
def test_pdf_javascript_is_found_through_every_filter_chain(tmp_path, stream, filt, extra):
    assert "JavaScript" in _pdf(tmp_path, stream, filt, extra)


def test_pdf_objects_that_cannot_be_read_are_reported(tmp_path):
    assert _pdf(tmp_path, b"garbage", b"/FlateDecode") == ["Compressed objects that cannot be inspected"]
    assert _pdf(tmp_path, zlib.compress(JS), b"9 0 R") == ["Compressed objects that cannot be inspected"]
    assert _pdf(tmp_path, zlib.compress(b"1 0 << /Type /Page >>"), b"/FlateDecode") == []


def test_pdf_image_bytes_that_spell_js_are_no_alarm(tmp_path):
    p = tmp_path / "scan.pdf"
    p.write_bytes(b"%PDF-1.7\n1 0 obj << /Subtype /Image /Filter /DCTDecode >>\nstream\n\xff\xd8 x/JS y /Encrypt \x00"
                  b"\nendstream\nendobj\n%%EOF")
    assert find_active_content("pdf", p) == []
    # an object placed inside a stream's bytes (the cross-reference table may point there) is still seen
    p.write_bytes(b"%PDF-1.7\n1 0 obj << /Subtype /Image /Filter /DCTDecode >>\nstream\n 7 0 obj <</S/JavaScript/JS(x)>>"
                  b"\nendstream\nendobj\n%%EOF")
    assert "JavaScript" in find_active_content("pdf", p)


def _ox(tmp_path, name, main, parts):
    p = tmp_path / name
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("[Content_Types].xml", f'<Types><Override PartName="/{main}" ContentType="x"/></Types>')
        for k, v in parts.items():
            z.writestr(k, v)
    return p


def _inner(parts):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for k, v in parts.items():
            z.writestr(k, v)
    return b.getvalue()


REL = "<Relationships><Relationship Id=\"r\" Type=\"http://x/%s\" Target=\"http://evil/t.dotm\" TargetMode=%s/></Relationships>"
CT = "[Content_Types].xml"


@pytest.mark.parametrize("name,main,parts", [
    ("macro-inside.docx", W, {W: "<w/>", "word/embeddings/x.xlsm": _inner({CT: "<Types/>", "xl/vbaProject.bin": b"\xd0\xcf"})}),
    ("macro-inside-as-xlsx.docx", W, {W: "<w/>", "word/embeddings/x.xlsx": _inner({CT: "<T/>", "xl/vbaProject.bin": b"1"})}),
    ("two-deep.docx", W, {W: "<w/>", "word/embeddings/x.docx": _inner(
        {CT: "<T/>", "word/embeddings/y.xlsm": _inner({CT: "<T/>", "xl/vbaProject.bin": b"1"})})}),
    ("exe.docx", W, {W: "<w/>", "word/media/image1.png": b"MZ\x90\x00"}),
    ("dde.xlsx", "xl/workbook.xml", {"xl/workbook.xml": "<w/>", "xl/externalLinks/externalLink1.xml":
                                     "<externalLink><ddeLink ddeService='cmd' ddeTopic='/c calc'/></externalLink>"}),
    ("split.docx", W, {W: "<w:p><w:r><w:instrText>DD</w:instrText></w:r><w:r><w:instrText>EAUTO c:\\\\cmd.exe</w:instrText></w:r></w:p>"}),
    ("comment.docx", W, {W: "<w:p><w:instrText>DDE<!-- -->AUTO cmd</w:instrText></w:p>"}),
    ("entity.docx", W, {W: "<w:p><w:instrText>&#68;DEAUTO cmd</w:instrText></w:p>"}),
    ("simple.docx", W, {W: "<w:fldSimple w:instr='DDE cmd'/>"}),
    ("header.docx", W, {W: "<w/>", "word/header2.xml": "<w:p><w:instrText>DDEAUTO cmd</w:instrText></w:p>"}),
    ("utf16.docx", W, {W: "<w:p><w:instrText>DDEAUTO cmd</w:instrText></w:p>".encode("utf-16")}),
    ("rel2.docx", W, {W: "<w/>", "word/_rels/settings.xml.rels": REL % ("attachedTemplate", '"External"')}),
    ("rel1.docx", W, {W: "<w/>", "word/_rels/settings.xml.rels": REL % ("attachedTemplate", "'External'")}),
    ("rel16.docx", W, {W: "<w/>", "word/_rels/settings.xml.rels": (REL % ("oleObject", '"External"')).encode("utf-16")}),
])
def test_office_active_content_is_found(tmp_path, name, main, parts):
    assert find_active_content(name.rsplit(".", 1)[1], _ox(tmp_path, name, main, parts)), name


def test_ordinary_office_documents_stay_quiet(tmp_path):
    parts = {W: "<w:p><w:t>The DDE protocol</w:t><w:instrText> PAGE </w:instrText><w:instrText>TOC \\o</w:instrText></w:p>",
             "word/_rels/document.xml.rels": REL % ("hyperlink", '"External"'), "word/media/a.png": b"\x89PNG",
             "word/embeddings/chart.xlsx": _inner({CT: "<Types/>", "xl/workbook.xml": "<w/>"})}
    assert find_active_content("docx", _ox(tmp_path, "ok.docx", W, parts)) == []


def test_mail_attachments_by_real_name_and_content(tmp_path):
    p = tmp_path / "a.eml"

    def eml(disp, body=b"hello", ctype=b"application/octet-stream", enc=b"7bit"):
        p.write_bytes(b"From: a\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=x\n\n--x\nContent-Type: " + ctype
                      + b"\nContent-Transfer-Encoding: " + enc + b"\nContent-Disposition: attachment; " + disp + b"\n\n" + body
                      + b"\n--x--\n")
        return find_active_content("eml", p)

    word = b"=?UTF-8?B?" + base64.b64encode(b"run.exe") + b"?="
    assert eml(b'filename="run.exe"')
    assert eml(b'filename="' + word + b'"')
    assert eml(b"filename*=UTF-8''run%2Eexe")
    assert eml(b"filename*0=\"ru\";\n filename*1=\"n.exe\"")
    assert eml(b'filename="photo.jpg"', base64.b64encode(b"MZ" + b"\0" * 40), enc=b"base64")
    assert eml(b'filename="x.html"', base64.b64encode(b"<SCRIPT>1</SCRIPT>"), b"text/html", b"base64")
    assert eml(b'filename="report www.site.com.pdf"') == []
    p.write_bytes(b"From a\nSubject: 1\n\nhi\n\nFrom b\nContent-Type: application/x; name=\"" + word + b"\"\n\nx\n")
    assert find_active_content("mbox", p)


def test_rtf_dde_in_pieces(tmp_path):
    p = tmp_path / "a.rtf"
    p.write_bytes(rb"{\rtf1{\field{\*\fldinst {\b DDE}{\i AUTO cmd}}{\fldrslt x}}}")
    assert find_active_content("rtf", p) == ["DDE field"]
    p.write_bytes(rb"{\rtf1{\field{\*\fldinst PAGE}{\fldrslt 1}} DDE}")
    assert find_active_content("rtf", p) == []
