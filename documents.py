"""Server-side preview generation. Original bytes are served by the download route."""
import io
import threading
import textwrap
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
        if pdfium is None:
            raise ValueError("PDF support requires pypdfium2. TXT, PNG and JPEG are available.")
        with PDF_LOCK:
            try:
                with pdfium.PdfDocument(data) as document:
                    count = len(document)
            except (pdfium.PdfiumError, ValueError) as exc:
                raise ValueError("Choose a readable PDF without a password.") from exc
        if not 1 <= count <= MAX_PAGES:
            raise ValueError("PDFs are limited to 150 pages.")
        return "pdf", count
    raise ValueError("Choose a PDF, UTF-8 TXT, PNG or JPEG file.")


def preview(kind, data, page):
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
    else:
        if pdfium is None:
            raise ValueError("The PDF preview engine is unavailable.")
        with PDF_LOCK:
            try:
                with pdfium.PdfDocument(data) as document:
                    pdf_page = document[page - 1]
                    try:
                        width, height = pdf_page.get_size()
                        if min(width, height) <= 0:
                            raise ValueError("This PDF page has invalid dimensions.")
                        scale = min(2.0, MAX_EDGE / max(width, height))
                        bitmap = pdf_page.render(scale=scale)
                        try:
                            bitmap.to_pil().save(output, format="PNG")
                        finally:
                            bitmap.close()
                    finally:
                        pdf_page.close()
            except (pdfium.PdfiumError, OverflowError, OSError) as exc:
                raise ValueError("This PDF page could not be rendered.") from exc
    return output.getvalue()


