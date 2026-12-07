"""Server-side preview generation. Original bytes are served by the download route."""
import io
import re
import shutil
import subprocess
import textwrap
import threading
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont, ImageOps

try:
    import pypdfium2 as pdfium
except ImportError:
    pdfium = None

MAX_FILE = 10 * 1024 * 1024
MAX_TEXT = 512 * 1024
MAX_PAGES = 150
MAX_EDGE = 1400

Image.MAX_IMAGE_PIXELS = 16_000_000
PDF_LOCK = threading.Lock()
TEXT_LINES_PER_PAGE = 42
PDFINFO = shutil.which("pdfinfo")
PDFTOPPM = shutil.which("pdftoppm")


def pdf_available():
    return pdfium is not None or bool(PDFINFO and PDFTOPPM)


def poppler(data, command, *arguments):
    try:
        result = subprocess.run([command, *arguments, "-"], input=data, capture_output=True,
                                check=True, timeout=5, shell=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("The PDF could not be processed. Choose a readable, unlocked PDF.") from exc
    return result.stdout


def pdf_pages(data):
    if not pdf_available():
        raise ValueError("Install pypdfium2 to upload and preview PDFs.")
    if pdfium is None:
        count = re.search(rb"^Pages:\s+([0-9]+)\s*$", poppler(data, PDFINFO), re.MULTILINE)
        if count is None:
            raise ValueError("The PDF page count is unavailable.")
        return int(count[1])
    with PDF_LOCK:
        try:
            with pdfium.PdfDocument(data) as document:
                return len(document)
        except (pdfium.PdfiumError, ValueError) as exc:
            raise ValueError("Choose a readable PDF without a password.") from exc


def text_lines(data):
    wrapper = textwrap.TextWrapper(width=78, replace_whitespace=False, drop_whitespace=False)
    lines = data.decode("utf-8-sig").splitlines() or [""]
    return [part for line in lines for part in (wrapper.wrap(line.expandtabs(4)) or [""])]


def classify(name, data):
    suffix = Path(name).suffix.lower()
    if not data or len(data) > MAX_FILE:
        raise ValueError("Choose a nonempty file up to 10 MB.")
    if suffix == ".txt":
        if len(data) > MAX_TEXT:
            raise ValueError("Text files are limited to 512 KB.")
        try:
            lines = text_lines(data)
        except UnicodeError as exc:
            raise ValueError("Text files must use UTF-8.") from exc
        pages = (len(lines) + TEXT_LINES_PER_PAGE - 1) // TEXT_LINES_PER_PAGE
        if pages > MAX_PAGES:
            raise ValueError("Text previews are limited to 150 pages.")
        return "text", pages
    if suffix in {".png", ".jpg", ".jpeg"}:
        try:
            with Image.open(io.BytesIO(data), formats=["PNG", "JPEG"]) as image:
                if image.width * image.height > Image.MAX_IMAGE_PIXELS:
                    raise ValueError("Images are limited to 16 megapixels.")
                image.load()
        except (OSError, SyntaxError, Image.DecompressionBombError) as exc:
            raise ValueError("Choose a valid PNG or JPEG image.") from exc
        return "image", 1
    if suffix == ".pdf":
        count = pdf_pages(data)
        if not 1 <= count <= MAX_PAGES:
            raise ValueError("PDFs are limited to 150 pages.")
        return "pdf", count
    raise ValueError("Choose a PDF, UTF-8 TXT, PNG or JPEG file.")


def preview(kind, data, page):
    if kind == "pdf":
        return preview_pdf(data, page)
    output = io.BytesIO()
    if kind == "text":
        first = (page - 1) * TEXT_LINES_PER_PAGE
        lines = text_lines(data)[first:first + TEXT_LINES_PER_PAGE]
        canvas = Image.new("RGB", (1240, max(180, 64 + 28 * len(lines))), "white")
        try:
            font = ImageFont.truetype("DejaVuSansMono.ttf", 18)
        except OSError:
            font = ImageFont.load_default(size=18)
        drawing = ImageDraw.Draw(canvas)
        for index, line in enumerate(lines):
            drawing.text((30, 28 + 28 * index), line, fill="#182b32", font=font)
        canvas.save(output, format="PNG")
    elif kind == "image":
        with Image.open(io.BytesIO(data), formats=["PNG", "JPEG"]) as source:
            image = ImageOps.exif_transpose(source).convert("RGB")
            image.thumbnail((MAX_EDGE, MAX_EDGE))
            image.save(output, format="PNG")
    return output.getvalue()


def preview_pdf(data, page):
    if not pdf_available():
        raise ValueError("The PDF preview engine is unavailable.")
    if pdfium is None:
        rendered = poppler(data, PDFTOPPM, "-f", str(page), "-l", str(page),
                           "-scale-to", str(MAX_EDGE), "-png", "-singlefile")
        if not rendered.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("This PDF page could not be rendered.")
        return rendered
    output = io.BytesIO()
    with PDF_LOCK:
        try:
            with pdfium.PdfDocument(data) as document:
                pdf_page = document[page - 1]
                try:
                    width, height = pdf_page.get_size()
                    if min(width, height) <= 0:
                        raise ValueError("This PDF page has invalid dimensions.")
                    bitmap = pdf_page.render(scale=min(2.0, MAX_EDGE / max(width, height)))
                    try:
                        bitmap.to_pil().save(output, format="PNG")
                    finally:
                        bitmap.close()
                finally:
                    pdf_page.close()
        except (pdfium.PdfiumError, OverflowError, OSError) as exc:
            raise ValueError("This PDF page could not be rendered.") from exc
    return output.getvalue()


