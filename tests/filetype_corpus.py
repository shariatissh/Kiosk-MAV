"""2.12: a corpus of real files (made by ffmpeg, LibreOffice, Pillow, python-pptx) and of disguised files.

``build_cases()`` returns ``Case`` items. The genuine files live in ``tests/fixtures/filetype``; renamed,
polyglot, damaged and disguised variants are built from them in memory, so the corpus stays small and every
case is reproducible. Expectations:

* ``ok``        – a genuine file under its own (or an equivalent) extension: must be accepted.
* ``harmless``  – a real, inert file under the extension of another format of the same kind (a PNG saved as
                  .jpg, a .docx saved as .doc, a bank's HTML table saved as .xls…): accepted with a note.
* ``fake``      – a program, script, active page, archive or installer hidden under another extension, a
                  document (PDF/Office) under another kind's extension that the role does not allow, or a polyglot
                  (a second, dangerous file glued to a real one): must be reported as disguised.
* ``other``     – a real, inert file (picture, sound, video, text) of a format the role does not allow (an MP3
                  named .jpg for a role that takes images only): not transferred, but not "disguised" and the drive is not stopped.
* ``damaged``   – broken or unrecognisable content: never transferred, but never called "disguised" either.

``roles`` optionally narrows the allowed formats for one case (default: every format in the corpus).
"""

from __future__ import annotations

import gzip
import io
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

FIX = Path(__file__).parent / "fixtures" / "filetype"


@dataclass
class Case:
    name: str          # file name on the drive (its extension is the claimed format)
    data: bytes
    expect: str        # ok | harmless | fake | damaged
    why: str = ""
    allowed: set[str] | None = field(default=None)  # None = the default "everything" role


def _fx(name: str) -> bytes:
    p = FIX / name
    if not p.exists() and (FIX / (name + ".gz")).exists():
        return gzip.decompress((FIX / (name + ".gz")).read_bytes())
    return p.read_bytes()


def _zip(entries: dict[str, bytes | str], first: str | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        order = ([first] if first else []) + [k for k in entries if k != first]
        for k in order:
            z.writestr(k, entries[k])
    return buf.getvalue()


PE = (b"MZ" + b"\x90\x00" * 29 + struct.pack("<I", 0x80)).ljust(0x80, b"\x00") + b"PE\x00\x00" + b"\x4c\x01" + b"\x00" * 300
ELF = b"\x7fELF\x02\x01\x01" + b"\x00" * 300
MACHO = b"\xcf\xfa\xed\xfe\x07\x00\x00\x01" + b"\x00" * 300
RAR = b"Rar!\x1a\x07\x01\x00" + b"\x00" * 200
SEVENZ = b"7z\xbc\xaf\x27\x1c\x00\x04" + b"\x00" * 200
GZ = gzip.compress(b"payload" * 50)
LNK = b"L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F" + b"\x00" * 200
CAB = b"MSCF\x00\x00\x00\x00" + b"\x00" * 200
SCRIPT_HTML = b"<html><head><script>new ActiveXObject('WScript.Shell').Run('calc')</script></head><body></body></html>"
SVG_SCRIPT = b'<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
HTA = b"<HTA:APPLICATION ID=x><script language=vbscript>CreateObject(\"WScript.Shell\").Run \"cmd\"</script>"
SHEBANG = b"#!/bin/sh\nrm -rf ~\n"
JAR = _zip({"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nMain-Class: A\n", "A.class": b"\xca\xfe\xba\xbe\x00\x00\x00\x34"})
APK = _zip({"AndroidManifest.xml": b"\x03\x00\x08\x00", "classes.dex": b"dex\n035\x00" + b"\x00" * 64})
PLAIN_ZIP = _zip({"readme.txt": "hello", "photo.jpg": b"\xff\xd8\xff\xe0"})


def _msi_like() -> bytes:
    """An OLE2 file that is not a Word document (an installer or unknown OLE): the .doc fixture with its
    WordDocument stream renamed."""
    data = bytearray(_fx("doc.doc"))
    needle = "WordDocument".encode("utf-16-le")
    i = data.find(needle)
    assert i > 0
    data[i:i + len(needle)] = "XordDocument".encode("utf-16-le")
    return bytes(data)


def _html_table() -> bytes:
    return ('<html xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:x="urn:schemas-microsoft-com:office:excel">'
            '<head><meta charset="utf-8"></head><body><table><tr><td>نام</td><td>مبلغ</td></tr>'
            '<tr><td>علی</td><td>12</td></tr></table></body></html>').encode()


def _xml_spreadsheet() -> bytes:
    return (b'<?xml version="1.0"?>\n<?mso-application progid="Excel.Sheet"?>\n'
            b'<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" '
            b'xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet"><Worksheet ss:Name="S"><Table><Row>'
            b'<Cell><Data ss:Type="String">a</Data></Cell></Row></Table></Worksheet></Workbook>')


def _docx_document2() -> bytes:
    """Word for Mac / Office Online sometimes name the main part word/document2.xml (found through _rels)."""
    src = zipfile.ZipFile(io.BytesIO(_fx("doc.docx")))
    out: dict[str, bytes | str] = {}
    for info in src.infolist():
        data = src.read(info)
        name = info.filename
        if name == "word/document.xml":
            name = "word/document2.xml"
        if name in ("_rels/.rels", "[Content_Types].xml"):
            data = data.replace(b"/word/document.xml", b"/word/document2.xml").replace(b"word/document.xml", b"word/document2.xml")
        out[name] = data
    return _zip(out, first="[Content_Types].xml")


def _xlsx_sparse() -> bytes:
    """A real workbook whose sheet is one value repeated many times: compresses far beyond 250:1."""
    src = zipfile.ZipFile(io.BytesIO(_fx("t.xlsx")))
    out: dict[str, bytes | str] = {}
    for info in src.infolist():
        data = src.read(info)
        if info.filename.endswith("sheet1.xml"):
            row = b'<row r="%d"><c r="A%d" t="n"><v>0</v></c></row>'
            rows = b"".join(row % (i, i) for i in range(1, 60000))
            data = data.replace(b"</sheetData>", rows + b"</sheetData>", 1) if b"</sheetData>" in data else data
            data = data.replace(b"<sheetData/>", b"<sheetData>" + rows + b"</sheetData>")
        out[info.filename] = data
    return _zip(out, first="[Content_Types].xml")


def _odt_mimetype_not_first() -> bytes:
    src = zipfile.ZipFile(io.BytesIO(_fx("doc.odt")))
    out = {i.filename: src.read(i) for i in src.infolist()}
    return _zip(out, first="content.xml")


def _wav_streaming(size_field: int) -> bytes:
    d = bytearray(_fx("a.wav"))
    d[4:8] = struct.pack("<I", size_field)
    return bytes(d)


def _wav_with_id3_chunk() -> bytes:
    tag = b"ID3\x04\x00\x00\x00\x00\x00\x0aTIT2\x00\x00\x00\x02\x00\x00\x00x"
    return _fx("a.wav") + b"id3 " + struct.pack("<I", len(tag)) + tag


def _avi_opendml() -> bytes:
    """An AVI over 1 GB is a RIFF 'AVI ' chunk followed by RIFF 'AVIX' chunks (OpenDML)."""
    body = b"AVIX" + b"LIST" + struct.pack("<I", 4 + 8 + 16) + b"movi" + b"00dc" + struct.pack("<I", 16) + b"\x00" * 16
    return _fx("v.avi") + b"RIFF" + struct.pack("<I", len(body)) + body


def _samsung_jpeg() -> bytes:
    """Samsung camera: JPEG + motion-photo MP4 + 'SEF' trailer (SEFH … SEFT)."""
    sef = b"SEFH" + b"\x6b\x00\x00\x00\x01\x00\x00\x00" + b"\x00" * 24 + struct.pack("<I", 44) + b"SEFT"
    return _fx("i_exif.jpg") + _fx("motion.mp4") + _fx("motion.mp4") + sef


def _google_motion_photo() -> bytes:
    return _fx("i_exif.jpg") + _fx("motion.mp4") + _fx("motion.mp4")


def _jpeg_no_app0(name: str) -> bytes:
    """Messenger-style JPEG (Telegram, WhatsApp re-encode): SOI straight into the tables, no JFIF/EXIF segment."""
    d = _fx(name)
    assert d[2:4] in (b"\xff\xe0", b"\xff\xe1")
    return d[:2] + d[4 + struct.unpack(">H", d[4:6])[0]:]


def _jpeg_no_eoi(name: str) -> bytes:
    """Picture saved without the 2-byte EOI end marker (some messengers, editors and cut-off saves)."""
    d = _fx(name)
    assert d.endswith(b"\xff\xd9")
    return d[:-2]


def _jpeg_stray_bytes() -> bytes:
    """Stray bytes between two segments ("extraneous bytes before marker" in libjpeg; viewers ignore them)."""
    d = _fx("i.jpg")
    i = d.index(b"\xff\xdb")
    j = i + 2 + struct.unpack(">H", d[i + 2:i + 4])[0]
    return d[:j] + b"\x00\x13\x37" + d[j:]


def _mp4_zero_padded() -> bytes:
    return _fx("v.mp4") + b"\x00" * 8192


def _pdf_trailing_junk() -> bytes:
    return _fx("doc.pdf") + b"\r\n\x00\x00Sent with a mailer that adds a footer after the PDF\r\n"


def _pdf_leading_junk() -> bytes:
    return b"\r\n\r\n" + _fx("doc.pdf")


def build_cases() -> list[Case]:
    c: list[Case] = []
    # ---------------------------------------------------------------- genuine files
    for name in sorted(p.name for p in FIX.iterdir()):
        real = name[:-3] if name.endswith(".gz") else name
        if real == "motion.mp4":
            continue
        c.append(Case(real, _fx(real), "ok", "genuine file made by a real tool"))
    text = "گزارش فروش ۱۴۰۳\nHello\n"
    c += [
        Case("utf16.txt", b"\xff\xfe" + text.encode("utf-16-le"), "ok", "UTF-16 with BOM (Notepad 'Unicode')"),
        Case("utf16-nobom.txt", text.encode("utf-16-le"), "ok", "UTF-16 without BOM (Windows exports)"),
        Case("utf16be.csv", "a,b\n1,2\n".encode("utf-16-be"), "ok", "UTF-16 BE without BOM"),
        Case("legacy.txt", "گزارش فروش سال 1403\nHello\n".encode("cp1256"), "ok", "Windows-1256 Persian text"),
        Case("dos.txt", b"old DOS text\r\nline 2\r\n\x1a", "ok", "DOS end-of-file mark Ctrl-Z"),
        Case("colors.log", b"2024-01-01 \x1b[31mERROR\x1b[0m disk full\n", "ok", "ANSI colour codes in a log"),
        Case("mzansi.txt", b"Mzansi branch sales report\n", "ok", "text that starts with the letters 'Mz'"),
        Case("bzh.csv", b"BZH,region\n1,2\n", "ok", "CSV that starts with the letters 'BZh'"),
        Case("note.md", b"#! not a shebang, a heading style\n", "ok", "'#!' without an interpreter path"),
        Case("code.txt", b"import os\nimport sys\n\ndef main():\n    print(os.getcwd())\n", "ok", "Python code saved as text"),
        Case("snippet.txt", b"XSS looks like <script>alert(1)</script> in a form field\n", "ok", "text that quotes HTML"),
        Case("settings.json", b'// VS Code settings\n{"a": 1, /* c */ "b": [1,2,],}\n', "ok", "JSON with comments"),
        Case("formfeed.txt", b"page 1\x0cpage 2\n", "ok", "form feed between pages"),
        Case("bom.json", b'\xef\xbb\xbf{"x": 1}', "ok", "JSON with a UTF-8 BOM"),
        Case("photo.jpeg", _fx("i.jpg"), "ok", "equivalent extension .jpeg"),
        Case("photo.jpe", _fx("i.jpg"), "ok", "equivalent extension .jpe"),
        Case("photo.jfif", _fx("i.jpg"), "ok", "equivalent extension .jfif"),
        Case("scan.tiff", _fx("i.tif"), "ok", "equivalent extension .tiff"),
        Case("PHOTO.JPG", _fx("i.jpg"), "ok", "upper-case extension"),
        Case("samsung.jpg", _samsung_jpeg(), "ok", "Samsung motion photo with SEF trailer"),
        Case("pixel.jpg", _google_motion_photo(), "ok", "Google motion photo (JPEG + MP4)"),
        Case("telegram.jpg", _jpeg_no_app0("i.jpg"), "ok", "messenger JPEG without a JFIF/EXIF segment"),
        Case("telegram-prog.jpg", _jpeg_no_app0("i_prog.jpg"), "ok", "progressive JPEG without a JFIF segment"),
        Case("no-end.jpg", _jpeg_no_eoi("i.jpg"), "ok", "JPEG without the EOI end marker"),
        Case("no-end-prog.jpg", _jpeg_no_eoi("i_prog.jpg"), "ok", "progressive JPEG without the EOI end marker"),
        Case("cut-off.jpg", _fx("i.jpg")[:800], "ok",
             "picture cut off inside the image data (viewers show a grey bottom; nothing can run)"),
        Case("stray.jpg", _jpeg_stray_bytes(), "ok", "stray bytes between JPEG segments"),
        Case("padded.mp4", _mp4_zero_padded(), "ok", "camera pads the file with zeros"),
        Case("mailer.pdf", _pdf_trailing_junk(), "ok", "bytes after %%EOF added by a mail system"),
        Case("leading.pdf", _pdf_leading_junk(), "ok", "blank lines before %PDF- (readers accept 1 KiB)"),
        Case("recorder.wav", _wav_streaming(0xFFFFFFFF), "ok", "recorder wrote 'unknown size'"),
        Case("crash.wav", _wav_streaming(0), "ok", "recorder stopped before writing the size"),
        Case("tagged.wav", _wav_with_id3_chunk(), "ok", "WAV with an ID3 chunk after the RIFF chunk"),
        Case("big.avi", _avi_opendml(), "ok", "AVI over 1 GB (OpenDML AVIX chunks)"),
        Case("mac.docx", _docx_document2(), "ok", "Word document whose main part is word/document2.xml"),
        Case("sparse.xlsx", _xlsx_sparse(), "ok", "workbook that compresses more than 250:1"),
        Case("third-party.odt", _odt_mimetype_not_first(), "ok", "OpenDocument whose mimetype entry is not first"),
        # one text format named as another is simply text: accepted without a note
        Case("txt-as.csv", _fx("t.txt"), "ok", "text named .csv"),
        Case("csv-as.txt", _fx("t.csv"), "ok", "CSV named .txt"),
        Case("json-as.txt", _fx("t.json"), "ok", "JSON named .txt"),
    ]
    # ---------------------------------------------------------------- harmless renames
    for real, claimed, why in [
        ("i.png", "png-as.jpg", "PNG saved as .jpg (screenshots, web)"),
        ("i.webp", "webp-as.jpg", "WebP saved as .jpg by a browser"),
        ("i.gif", "gif-as.jpg", "GIF saved as .jpg"),
        ("i.bmp", "bmp-as.jpg", "BMP saved as .jpg"),
        ("i.jpg", "jpg-as.png", "JPEG saved as .png"),
        ("i.jpg", "jpg-as.heic", "iPhone 'most compatible' export"),
        ("i.tif", "tif-as.jpg", "scanner TIFF named .jpg"),
        ("v.mkv", "mkv-as.mp4", "Matroska named .mp4"),
        ("v.mp4", "mp4-as.mkv", "MP4 named .mkv"),
        ("v.webm", "webm-as.mp4", "WebM named .mp4"),
        ("v.mp4", "mp4-as.avi", "MP4 named .avi"),
        ("a.mp3", "mp3-as.wav", "MP3 named .wav"),
        ("a.wav", "wav-as.mp3", "WAV named .mp3"),
        ("a.m4a", "m4a-as.mp3", "M4A named .mp3 (phone recorders)"),
        ("a.aac", "aac-as.m4a", "raw AAC named .m4a"),
        ("a.ogg", "ogg-as.mp3", "Ogg named .mp3"),
        ("doc.docx", "docx-as.doc", "Word 2007+ file saved as .doc"),
        ("doc.doc", "doc-as.docx", "Word 97 file saved as .docx"),
        ("doc.rtf", "rtf-as.doc", "RTF saved as .doc (WordPad, old systems)"),
        ("doc.odt", "odt-as.docx", "OpenDocument text named .docx"),
        ("t.xlsx", "xlsx-as.xls", "Excel 2007+ workbook named .xls"),
        ("t.xls", "xls-as.xlsx", "Excel 97 workbook named .xlsx"),
        ("t.csv", "csv-as.xls", "CSV export named .xls (bank and accounting exports)"),
        ("t.tsv", "tsv-as.xls", "tab-separated export named .xls"),
        ("s.pptx", "pptx-as.ppt", "PowerPoint 2007+ named .ppt"),
        ("s.ppt", "ppt-as.pptx", "PowerPoint 97 named .pptx"),
    ]:
        c.append(Case(claimed, _fx(real), "harmless", why))
    c += [
        Case("bank-export.xls", _html_table(), "harmless", "HTML table saved as .xls (no scripts)"),
        Case("xml2003.xls", _xml_spreadsheet(), "harmless", "Excel 2003 XML spreadsheet named .xls"),
        Case("png-only-role.jpg", _fx("i.png"), "harmless", "PNG named .jpg, role allows only jpg", {"jpg"}),
        Case("docx-only-doc.doc", _fx("doc.docx"), "harmless", "docx named .doc, role allows only doc", {"doc"}),
    ]
    # ---------------------------------------------------------------- disguised files and polyglots
    for data, claimed, why in [
        (PE, "invoice.pdf", "Windows program named .pdf"),
        (PE, "photo.jpg", "Windows program named .jpg"),
        (PE, "report.docx", "Windows program named .docx"),
        (PE, "readme.txt", "Windows program named .txt"),
        (PE, "movie.mp4", "Windows program named .mp4"),
        (PE, "sheet.xls", "Windows program named .xls"),
        (ELF, "pic.png", "Linux program named .png"),
        (MACHO, "clip.mov", "macOS program named .mov"),
        (PLAIN_ZIP, "holiday.jpg", "ZIP archive named .jpg"),
        (PLAIN_ZIP, "letter.docx", "ZIP archive (not an office file) named .docx"),
        (JAR, "contract.docx", "Java program named .docx"),
        (APK, "budget.xlsx", "Android app named .xlsx"),
        (RAR, "scan.png", "RAR archive named .png"),
        (SEVENZ, "paper.pdf", "7-Zip archive named .pdf"),
        (GZ, "notes.txt", "gzip archive named .txt"),
        (CAB, "memo.doc", "cabinet installer named .doc"),
        (SHEBANG, "todo.txt", "shell script named .txt"),
        (SHEBANG, "image.jpg", "shell script named .jpg"),
        (SCRIPT_HTML, "photo2.jpg", "HTML page with script named .jpg"),
        (SCRIPT_HTML, "report.xls", "HTML page with script named .xls"),
        (SCRIPT_HTML, "letter.doc", "HTML page with script named .doc"),
        (SCRIPT_HTML, "readme2.txt", "HTML page with script named .txt"),
        (SVG_SCRIPT, "logo.png", "SVG with script named .png"),
        (HTA, "manual.txt", "HTA application named .txt"),
        (LNK, "cv.pdf", "Windows shortcut named .pdf"),
        (_msi_like(), "form.doc", "OLE file that is not a Word document (installer) named .doc"),
        (_fx("i.jpg") + PLAIN_ZIP, "polyglot.jpg", "JPEG with a ZIP glued after it"),
        (_fx("i.png") + PE, "polyglot.png", "PNG with a program glued after it"),
        (_fx("i.gif") + SCRIPT_HTML, "polyglot.gif", "GIF with a script page glued after it"),
        (_fx("doc.pdf") + PLAIN_ZIP, "polyglot.pdf", "PDF with a ZIP glued after %%EOF"),
        (_fx("v.mp4") + PE, "polyglot.mp4", "MP4 with a program glued after it"),
        (_fx("i.jpg") + _fx("motion.mp4") + PE, "polyglot2.jpg", "motion photo with a program glued after it"),
        (_jpeg_no_eoi("i.jpg") + PE, "noend-pe.jpg", "JPEG without end marker hiding a program after the image data"),
        (_jpeg_no_eoi("i_prog.jpg") + PLAIN_ZIP, "noend-zip.jpg", "JPEG without end marker hiding a ZIP"),
    ]:
        c.append(Case(claimed, data, "fake", why))
    images_only = {"jpg", "jpeg", "png", "gif", "bmp", "webp", "tif", "tiff", "heic"}
    c += [
        Case("pdf-as-image.jpg", _fx("doc.pdf"), "fake", "PDF named .jpg, role allows images only", images_only),
        Case("docx-as-image.png", _fx("doc.docx"), "fake", "Word document named .png, role allows images only",
             images_only),
        Case("mp3-as-image.jpg", _fx("a.mp3"), "other", "MP3 named .jpg, role allows images only", images_only),
        Case("text-as-image.png", _fx("t.txt"), "other", "text named .png, role allows images only", images_only),
        Case("mp4-as-image.jpg", _fx("v.mp4"), "other", "video named .jpg, role allows images only", images_only),
    ]
    # ---------------------------------------------------------------- damaged / unrecognisable
    c += [
        Case("half.jpg", _fx("i.jpg")[: len(_fx("i.jpg")) // 2], "damaged", "JPEG cut before its image data (card pulled out)"),
        Case("noise.jpg", bytes((i * 73 + 41) % 256 for i in range(4096)), "damaged", "random bytes named .jpg"),
        Case("zeros.mp4", b"\x00" * 4096, "damaged", "empty sectors named .mp4"),
        Case("cut.docx", _fx("doc.docx")[:2000], "damaged", "Word document cut short"),
        Case("broken.pdf", b"%PDF-1.7\n1 0 obj\n<<>>\n", "damaged", "PDF without an end"),
    ]
    return c


def all_extensions(cases: list[Case]) -> set[str]:
    return {Path(x.name).suffix.lstrip(".").lower() for x in cases}
