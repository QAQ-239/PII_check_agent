import json
import re
import os
from pathlib import Path
from typing import Dict, List, Optional, Tuple

MODEL_ROOT = Path(__file__).resolve().parent.parent / "model"
PROJECT_ROOT = MODEL_ROOT.parent

os.environ.setdefault("PADDLE_PDX_DISABLE_MODEL_SOURCE_CHECK", "True")


def _safe_import_pymupdf():
    try:
        import fitz  # type: ignore

        return fitz
    except Exception:
        return None


def _safe_import_docx():
    try:
        import docx  # type: ignore

        return docx
    except Exception:
        return None


def _safe_import_paddleocr():
    try:
        from paddleocr import PaddleOCR  # type: ignore

        return PaddleOCR
    except Exception:
        return None


def _safe_import_numpy():
    try:
        import numpy as np  # type: ignore

        return np
    except Exception:
        return None


def _safe_import_pil():
    try:
        from PIL import Image, ImageDraw  # type: ignore

        return Image, ImageDraw
    except Exception:
        return None, None


def _load_paddleocr_local() -> object:
    PaddleOCR = _safe_import_paddleocr()
    if PaddleOCR is None:
        raise RuntimeError("PaddleOCR not installed. Please install paddleocr and paddlepaddle-gpu.")

    det_dir = os.getenv("PADDLE_OCR_DET_MODEL_DIR")
    rec_dir = os.getenv("PADDLE_OCR_REC_MODEL_DIR")
    cls_dir = os.getenv("PADDLE_OCR_CLS_MODEL_DIR")

    candidate_roots = []
    configured_root = os.getenv("PADDLE_OCR_MODEL_ROOT")
    if configured_root:
        candidate_roots.append(Path(configured_root))
    candidate_roots.append(MODEL_ROOT)
    candidate_roots.extend(sorted(PROJECT_ROOT.glob("model_ocr_*"), reverse=True))

    for root in candidate_roots:
        if not det_dir:
            candidate = root / "PP-OCRv5_server_det_infer"
            if candidate.exists():
                det_dir = str(candidate)
        if not rec_dir:
            candidate = root / "PP-OCRv5_server_rec_infer"
            if candidate.exists():
                rec_dir = str(candidate)
        if not cls_dir:
            candidate = root / "ch_ppocr_mobile_v2.0_cls_infer"
            if candidate.exists():
                cls_dir = str(candidate)
        if det_dir and rec_dir:
            break

    if not det_dir or not rec_dir:
        missing = []
        if not det_dir:
            missing.append("det")
        if not rec_dir:
            missing.append("rec")
        raise RuntimeError(
            "Missing local OCR model dirs for: "
            + ",".join(missing)
            + ". Set env PADDLE_OCR_DET_MODEL_DIR/PADDLE_OCR_REC_MODEL_DIR"
            " or place extracted model folders under the project model/model_ocr_* directory."
        )

    for p in [det_dir, rec_dir]:
        if not Path(p).exists():
            raise RuntimeError(f"OCR model dir not found: {p}")
    if cls_dir and not Path(cls_dir).exists():
        raise RuntimeError(f"OCR model dir not found: {cls_dir}")

    kwargs = {
        "lang": "ch",
        "ocr_version": "PP-OCRv5",
        "text_detection_model_dir": det_dir,
        "text_recognition_model_dir": rec_dir,
        "use_doc_orientation_classify": False,
        "use_doc_unwarping": False,
        "use_textline_orientation": False,
    }
    if cls_dir:
        kwargs["textline_orientation_model_dir"] = cls_dir
    return PaddleOCR(**kwargs)


def _ocr_from_ndarray(ocr_engine: str, image_ndarray) -> Tuple[str, List[Dict]]:
    if ocr_engine != "paddleocr":
        raise RuntimeError(f"Unsupported ocr_engine: {ocr_engine}. Currently supports: paddleocr")

    ocr = _load_paddleocr_local()
    raw = ocr.ocr(image_ndarray)

    lines: List[str] = []
    spans: List[Dict] = []

    if raw and len(raw) > 0:
        first = raw[0]

        # PaddleOCR 3.x dict-style output.
        if isinstance(first, dict):
            texts = first.get("rec_texts") or []
            scores = first.get("rec_scores") or []
            polys = first.get("rec_polys") or []
            for idx, txt in enumerate(texts):
                txt = str(txt).strip()
                if not txt:
                    continue
                score = float(scores[idx]) if idx < len(scores) and scores[idx] is not None else 0.0
                poly = polys[idx] if idx < len(polys) else None
                if poly is None:
                    continue
                xs = [float(pt[0]) for pt in poly]
                ys = [float(pt[1]) for pt in poly]
                x0, y0, x1, y1 = min(xs), min(ys), max(xs), max(ys)
                lines.append(txt)
                spans.append({"text": txt, "bbox": [x0, y0, x1, y1], "score": score})

        # PaddleOCR 2.x legacy list-style output.
        elif first:
            for item in first:
                if not item or len(item) < 2:
                    continue
                box = item[0]
                text_info = item[1]
                if not text_info or len(text_info) < 1:
                    continue
                txt = str(text_info[0]).strip()
                if not txt:
                    continue
                score = float(text_info[1]) if len(text_info) > 1 and text_info[1] is not None else 0.0
                xs = [float(pt[0]) for pt in box]
                ys = [float(pt[1]) for pt in box]
                x0, y0, x1, y1 = min(xs), min(ys), max(xs), max(ys)
                lines.append(txt)
                spans.append({"text": txt, "bbox": [x0, y0, x1, y1], "score": score})

    return "\n".join(lines), spans


def extract_pdf_text(file_path: str, enable_ocr: bool = True, ocr_engine: str = "paddleocr") -> Tuple[List[Dict], List[str]]:
    warnings: List[str] = []
    fitz = _safe_import_pymupdf()
    if fitz is None:
        raise RuntimeError("PyMuPDF not installed. Please install pymupdf to process PDF files.")

    doc = fitz.open(file_path)
    pages: List[Dict] = []
    try:
        for page_idx in range(len(doc)):
            page = doc[page_idx]
            text = (page.get_text("text") or "").strip()
            pages.append({"page": page_idx + 1, "text": text, "source": "pdf_text", "ocr_spans": []})

        is_scanned = all(not p["text"] for p in pages)
        if is_scanned:
            warnings.append("PDF appears to be scanned/image-only.")
            if not enable_ocr:
                warnings.append("OCR disabled by request.")
                return pages, warnings

            np = _safe_import_numpy()
            if np is None:
                raise RuntimeError("numpy not installed. OCR requires numpy.")

            ocr_pages: List[Dict] = []
            scale = 2.0
            for page_idx in range(len(doc)):
                page = doc[page_idx]
                pix = page.get_pixmap(matrix=fitz.Matrix(scale, scale), alpha=False)
                arr = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, pix.n)

                text, spans = _ocr_from_ndarray(ocr_engine=ocr_engine, image_ndarray=arr)
                # map bbox from rendered image coords back to page coords
                mapped_spans = []
                for s in spans:
                    x0, y0, x1, y1 = s["bbox"]
                    mapped_spans.append(
                        {
                            "text": s["text"],
                            "bbox": [x0 / scale, y0 / scale, x1 / scale, y1 / scale],
                            "score": s["score"],
                        }
                    )

                ocr_pages.append(
                    {
                        "page": page_idx + 1,
                        "text": text.strip(),
                        "source": "ocr",
                        "ocr_spans": mapped_spans,
                    }
                )

            warnings.append(f"OCR applied with engine={ocr_engine}.")
            return ocr_pages, warnings

        return pages, warnings
    finally:
        doc.close()


def extract_docx_text(file_path: str) -> Tuple[List[Dict], List[str]]:
    warnings: List[str] = []
    docx = _safe_import_docx()
    if docx is None:
        raise RuntimeError("python-docx not installed. Please install python-docx to process DOCX files.")

    doc = docx.Document(file_path)
    chunks = [p.text.strip() for p in doc.paragraphs if p.text and p.text.strip()]
    text = "\n".join(chunks)
    return [{"page": 1, "text": text, "source": "docx", "ocr_spans": []}], warnings


def extract_image_text(file_path: str, ocr_engine: str = "paddleocr") -> Tuple[List[Dict], List[str]]:
    warnings: List[str] = []
    fitz = _safe_import_pymupdf()
    np = _safe_import_numpy()
    if fitz is None or np is None:
        raise RuntimeError("image OCR requires PyMuPDF and numpy.")

    pix = fitz.Pixmap(file_path)
    arr = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width, pix.n)
    text, spans = _ocr_from_ndarray(ocr_engine=ocr_engine, image_ndarray=arr)
    return [{"page": 1, "text": text.strip(), "source": "ocr_image", "ocr_spans": spans}], warnings


def extract_plain_text(file_path: str) -> Tuple[List[Dict], List[str]]:
    suffix = Path(file_path).suffix.lower()
    raw = Path(file_path).read_text(encoding="utf-8", errors="ignore")

    if suffix == ".txt":
        return [{"page": 1, "text": raw.strip(), "source": "txt", "ocr_spans": []}], []

    if suffix == ".json":
        try:
            data = json.loads(raw)
            if isinstance(data, list):
                lines = []
                for obj in data:
                    if isinstance(obj, dict) and obj.get("text"):
                        lines.append(str(obj["text"]))
                return [{"page": 1, "text": "\n".join(lines), "source": "json", "ocr_spans": []}], []
        except Exception:
            pass
        return [{"page": 1, "text": raw.strip(), "source": "json", "ocr_spans": []}], ["JSON parsing failed, fallback to raw text."]

    if suffix == ".csv":
        return [{"page": 1, "text": raw.strip(), "source": "csv", "ocr_spans": []}], ["CSV parsed as raw text; structured parsing not applied in document route."]

    return [{"page": 1, "text": raw.strip(), "source": "text", "ocr_spans": []}], []


def extract_document_text(
    file_path: str,
    enable_ocr: bool = True,
    ocr_engine: str = "paddleocr",
) -> Tuple[List[Dict], List[str]]:
    suffix = Path(file_path).suffix.lower()

    if suffix == ".pdf":
        return extract_pdf_text(file_path, enable_ocr=enable_ocr, ocr_engine=ocr_engine)
    if suffix == ".docx":
        return extract_docx_text(file_path)
    if suffix in {".txt", ".json", ".csv"}:
        return extract_plain_text(file_path)
    if suffix in {".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff"}:
        if not enable_ocr:
            raise RuntimeError("Image files require OCR. Please set enable_ocr=true")
        return extract_image_text(file_path, ocr_engine=ocr_engine)

    raise RuntimeError(f"Unsupported file type: {suffix}. Supported: .pdf/.docx/.txt/.json/.csv/.png/.jpg")


def _fragment_candidates(fragment: str) -> List[str]:
    base = fragment.strip()
    if len(base) < 2:
        return []

    candidates: List[str] = []
    seen = set()

    def add(value: str) -> None:
        item = value.strip()
        if len(item) < 2 or item in seen:
            return
        seen.add(item)
        candidates.append(item)

    add(base)
    add(re.sub(r"\s+", " ", base))
    add(re.sub(r"\s+", "", base))

    for part in re.split(r"[\r\n]+", base):
        add(part)
    for part in re.split(r"[，,。；;]", base):
        add(part)

    return candidates


def redact_pdf_by_fragments(src_pdf: str, dst_pdf: str, page_fragments: Dict[int, List[str]]) -> Dict[str, int]:
    fitz = _safe_import_pymupdf()
    if fitz is None:
        raise RuntimeError("PyMuPDF not installed. Please install pymupdf for PDF redaction output.")

    doc = fitz.open(src_pdf)
    redaction_count = 0
    try:
        for page_idx, fragments in page_fragments.items():
            if page_idx < 1 or page_idx > len(doc):
                continue
            page = doc[page_idx - 1]
            uniq = []
            seen = set()
            for f in fragments:
                k = f.strip()
                if len(k) < 2:
                    continue
                if k not in seen:
                    seen.add(k)
                    uniq.append(k)

            for frag in uniq:
                rects = []
                for candidate in _fragment_candidates(frag):
                    rects.extend(page.search_for(candidate))
                for r in rects:
                    page.add_redact_annot(r, fill=(0, 0, 0))
                    redaction_count += 1

            if uniq:
                page.apply_redactions(images=2, graphics=2, text=0)

        Path(dst_pdf).parent.mkdir(parents=True, exist_ok=True)
        doc.save(dst_pdf, garbage=4, deflate=True)
        return {"redaction_boxes": redaction_count, "pages": len(doc)}
    finally:
        doc.close()


def redact_pdf_by_bboxes(src_pdf: str, dst_pdf: str, page_bboxes: Dict[int, List[List[float]]]) -> Dict[str, int]:
    fitz = _safe_import_pymupdf()
    if fitz is None:
        raise RuntimeError("PyMuPDF not installed. Please install pymupdf for PDF redaction output.")

    doc = fitz.open(src_pdf)
    redaction_count = 0
    try:
        for page_idx, bboxes in page_bboxes.items():
            if page_idx < 1 or page_idx > len(doc):
                continue
            page = doc[page_idx - 1]

            for b in bboxes:
                if len(b) != 4:
                    continue
                x0, y0, x1, y1 = b
                rect = fitz.Rect(float(x0), float(y0), float(x1), float(y1))
                page.add_redact_annot(rect, fill=(0, 0, 0))
                redaction_count += 1

            if bboxes:
                page.apply_redactions(images=2, graphics=2, text=0)

        Path(dst_pdf).parent.mkdir(parents=True, exist_ok=True)
        doc.save(dst_pdf, garbage=4, deflate=True)
        return {"redaction_boxes": redaction_count, "pages": len(doc)}
    finally:
        doc.close()


def redact_image_by_bboxes(src_img: str, dst_img: str, bboxes: List[List[float]]) -> Dict[str, int]:
    Image, ImageDraw = _safe_import_pil()
    if Image is None or ImageDraw is None:
        raise RuntimeError("Pillow not installed. Please install pillow for image redaction output.")

    image = Image.open(src_img).convert("RGB")
    draw = ImageDraw.Draw(image)
    redaction_count = 0

    for bbox in bboxes:
        if len(bbox) != 4:
            continue
        x0, y0, x1, y1 = [float(v) for v in bbox]
        draw.rectangle([x0, y0, x1, y1], fill=(0, 0, 0))
        redaction_count += 1

    Path(dst_img).parent.mkdir(parents=True, exist_ok=True)
    image.save(dst_img)
    return {"redaction_boxes": redaction_count, "pages": 1}


def _estimate_sub_bbox(full_text: str, frag: str, bbox: List[float]) -> List[float]:
    x0, y0, x1, y1 = [float(v) for v in bbox]
    if not full_text or not frag or frag not in full_text:
        return [x0, y0, x1, y1]

    start = full_text.find(frag)
    end = start + len(frag)
    total = max(len(full_text), 1)
    width = max(x1 - x0, 1.0)

    est_x0 = x0 + width * (start / total)
    est_x1 = x0 + width * (end / total)
    pad = min(3.0, width * 0.02)
    return [max(x0, est_x0 - pad), y0, min(x1, est_x1 + pad), y1]



def build_bbox_map_from_findings(pages: List[Dict], findings: List[Dict]) -> Dict[int, List[List[float]]]:
    page_bboxes: Dict[int, List[List[float]]] = {}
    find_by_page: Dict[int, List[str]] = {}

    for f in findings:
        page_no = int(f.get("page", 0))
        frag = str(f.get("text_fragment", "")).strip()
        if page_no > 0 and frag:
            find_by_page.setdefault(page_no, []).append(frag)

    for p in pages:
        if p.get("source") not in {"ocr", "ocr_image"}:
            continue
        page_no = int(p["page"])
        spans = p.get("ocr_spans", [])
        frags = find_by_page.get(page_no, [])
        if not frags:
            continue

        bboxes = []
        used = set()
        for frag in frags:
            matched = False
            for idx, s in enumerate(spans):
                txt = str(s.get("text", "")).strip()
                if idx in used or not txt:
                    continue
                bb = s.get("bbox")
                if not (isinstance(bb, list) and len(bb) == 4):
                    continue

                if frag == txt:
                    bboxes.append([float(bb[0]), float(bb[1]), float(bb[2]), float(bb[3])])
                    used.add(idx)
                    matched = True
                    break

                if frag in txt:
                    bboxes.append(_estimate_sub_bbox(txt, frag, bb))
                    used.add(idx)
                    matched = True
                    break

            if matched:
                continue

            for candidate in _fragment_candidates(frag):
                for idx, s in enumerate(spans):
                    txt = str(s.get("text", "")).strip()
                    if idx in used or not txt:
                        continue
                    bb = s.get("bbox")
                    if not (isinstance(bb, list) and len(bb) == 4):
                        continue

                    if candidate == txt:
                        bboxes.append([float(bb[0]), float(bb[1]), float(bb[2]), float(bb[3])])
                        used.add(idx)
                        continue

                    if candidate in txt:
                        bboxes.append(_estimate_sub_bbox(txt, candidate, bb))
                        used.add(idx)

        if bboxes:
            page_bboxes[page_no] = bboxes

    return page_bboxes


def ensure_dir(path: str) -> None:
    os.makedirs(path, exist_ok=True)


def _iter_docx_paragraphs(doc) -> List[object]:
    paragraphs = list(doc.paragraphs)
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                paragraphs.extend(cell.paragraphs)
    return paragraphs


def redact_docx_text(src_docx: str, dst_docx: str, strict_level: str, detection_engine: str) -> Dict[str, int]:
    docx = _safe_import_docx()
    if docx is None:
        raise RuntimeError("python-docx not installed. Please install python-docx to process DOCX files.")

    from app.models import DetectionEngine, StrictLevel
    from app.service import mask_text, review_text

    doc = docx.Document(src_docx)
    redaction_count = 0

    for paragraph in _iter_docx_paragraphs(doc):
        raw = paragraph.text or ""
        if not raw.strip():
            continue
        findings, _, _, _ = review_text(
            text=raw,
            strict_level=StrictLevel(strict_level),
            detection_engine=DetectionEngine(detection_engine),
        )
        if not findings:
            continue
        masked = mask_text(raw, findings)
        if masked == raw:
            continue
        paragraph.text = masked
        redaction_count += len(findings)

    Path(dst_docx).parent.mkdir(parents=True, exist_ok=True)
    doc.save(dst_docx)
    return {"redaction_boxes": redaction_count, "pages": 1}
