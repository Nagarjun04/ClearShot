"""Tabular metadata exports and printable ClearShot reports."""

import csv
import io
import json
import math
import re
from collections import Counter
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import CondPageBreak, Flowable, LongTable, Paragraph, SimpleDocTemplate, Spacer


FORMULA_PREFIX = re.compile(r'^[\s\ufeff]*[=+\-@＝＋－＠]')


def csv_safe(value):
    """Neutralize formula-like text without converting numeric values to text."""
    if isinstance(value, str) and (value.startswith(('\t', '\r', '\n')) or FORMULA_PREFIX.match(value)):
        return "'" + value
    return value


def csv_bytes(header, rows):
    out = io.StringIO(newline='')
    writer = csv.writer(out)
    writer.writerow(header)
    for row in rows:
        writer.writerow(csv_safe(value) for value in row)
    return out.getvalue().encode('utf-8-sig')


def as_number(value):
    """EXIF rational values can be serialized as fractions or numbers."""
    try:
        if isinstance(value, str) and '/' in value:
            numerator, denominator = value.split('/', 1)
            value = float(numerator) / float(denominator)
        elif not isinstance(value, (int, float)):
            value = float(value)
        return value if math.isfinite(value) else None
    except (TypeError, ValueError, ZeroDivisionError, OverflowError):
        return None


INVENTORY_FIELDS = (
    ('filename', 'filename'), ('format', 'format'), ('size_bytes', 'size_bytes'),
    ('width_px', 'width'), ('height_px', 'height'), ('frame_count', 'frame_count'),
    ('camera_make', 'camera_make'), ('camera_model', 'camera_model'), ('lens_model', 'lens_model'),
    ('capture_datetime_exif', 'date_taken'), ('capture_utc_offset', 'offset_original'),
    ('modified_datetime_exif', 'date_modified'), ('modified_utc_offset', 'offset_modified'),
    ('digitized_datetime_exif', 'date_digitized'), ('digitized_utc_offset', 'offset_digitized'),
    ('filesystem_created_utc', 'filesystem_created_utc'), ('filesystem_modified_utc', 'filesystem_modified_utc'),
)


def export_csv(records):
    """An inventory with one row per analyzed file and no nested EXIF blobs."""
    header = [column for column, _ in INVENTORY_FIELDS] + [
        'iso', 'aperture_f_number', 'exposure_seconds', 'focal_length_mm',
        'has_exif', 'has_usable_gps', 'latitude_deg', 'longitude_deg', 'gps_issue',
        'software_tags', 'integrity_status', 'sha256', 'md5',
        'exif_payload_sha256', 'exif_payload_md5', 'indicator_count', 'indicators',
        'integrity_details', 'parser_notes',
    ]

    def rows():
        for record in records:
            flags = record['flags']
            gps = record['has_gps']
            yield [
                *(record.get(key) for _, key in INVENTORY_FIELDS),
                as_number(record['iso']), as_number(record['aperture']),
                as_number(record['shutter_speed']), as_number(record['focal_length']),
                record['has_exif'], gps, record['lat'] if gps else None, record['lon'] if gps else None,
                record['gps_issue'], '; '.join(record['software']), record['integrity_status'],
                record['sha256'], record['md5'], record['exif_payload_sha256'], record['exif_payload_md5'],
                len(flags), '\n'.join(flags), '\n'.join(record['integrity_details']), '\n'.join(record['notes']),
            ]

    return csv_bytes(header, rows())


def export_tags_csv(records):
    """A filterable long-form export of the raw parser sections."""
    def rows():
        for record in records:
            for group, tags in record['tags'].items():
                for tag, value in tags.items():
                    if not isinstance(value, str):
                        value = json.dumps(value, ensure_ascii=False, separators=(',', ':'))
                    yield record['filename'], group, tag, value

    return csv_bytes(('filename', 'tag_group', 'tag', 'value'), rows())


INK = colors.HexColor('#181B16')
MUTED = colors.HexColor('#4E5949')
LINE = colors.HexColor('#D9DFD2')
PANEL = colors.HexColor('#EEF2E7')
GREEN = colors.HexColor('#37552A')
LIME = colors.HexColor('#D9F47C')
WIDTH = A4[0] - 84
TOP_MARGIN, BOTTOM_MARGIN = 54, 46
FULL_FRAME_HEIGHT = A4[1] - TOP_MARGIN - BOTTOM_MARGIN - 12


def pdf_text(value):
    """Keep report markup inert, with visible escapes outside the print font."""
    value = str(value).replace('\r\n', '\n').replace('\r', '\n')
    value = ''.join(
        char if char.isprintable() or char == '\n' else ascii(char)[1:-1]
        for char in value
    )
    return escape(value.encode('cp1252', errors='backslashreplace').decode('cp1252')).replace('\n', '<br/>')


TITLE = ParagraphStyle('ReportTitle', fontName='Helvetica-Bold', fontSize=27, leading=32, textColor=INK, spaceAfter=5)
SECTION = ParagraphStyle('ReportSection', fontName='Helvetica-Bold', fontSize=15, leading=19, textColor=INK,
                         spaceBefore=16, spaceAfter=8)
BODY = ParagraphStyle('ReportBody', fontSize=9.5, leading=13, textColor=INK, splitLongWords=True)
SMALL = ParagraphStyle('ReportSmall', parent=BODY, fontSize=8.5, leading=12, textColor=MUTED, spaceAfter=4)
CELL = ParagraphStyle('ReportCell', parent=BODY, fontSize=8.6, leading=11)
COLUMN = ParagraphStyle('ReportColumn', parent=CELL, fontName='Helvetica-Bold', textColor=colors.white)
KPI_VALUE = ParagraphStyle('ReportMetric', fontName='Helvetica-Bold', fontSize=20, leading=24, textColor=GREEN)


class Coverage(Flowable):
    """Compact, print-sharp bars drawn directly in the PDF."""

    def __init__(self, counts, total):
        super().__init__()
        self.counts = counts
        self.total = total
        self.width = WIDTH - 12  # Default ReportLab frame has 6 pt padding on each side.
        self.height = 66

    def draw(self):
        canvas = self.canv
        label_width, value_width = 117, 96
        bar_width = self.width - label_width - value_width
        for index, (label, count) in enumerate(self.counts):
            y = self.height - 15 - index * 21
            share = count / self.total if self.total else 0
            canvas.setFillColor(INK)
            canvas.setFont('Helvetica', 9)
            canvas.drawString(0, y, label)
            canvas.drawRightString(self.width, y, f'{count:,} / {self.total:,}  ({share:.0%})')
            canvas.setFillColor(PANEL)
            canvas.roundRect(label_width, y - 1, bar_width, 8, 4, stroke=0, fill=1)
            if count:
                filled = bar_width * share
                canvas.setFillColor(GREEN)
                canvas.roundRect(label_width, y - 1, filled, 8, min(4, filled / 2), stroke=0, fill=1)


class ReportDocument(SimpleDocTemplate):
    def afterFlowable(self, flowable):
        if isinstance(flowable, Paragraph) and flowable.style is SECTION:
            title = flowable.getPlainText()
            self.canv.bookmarkPage(title)
            self.canv.addOutlineEntry(title, title)


class ReportTable(LongTable):
    def split(self, availWidth, availHeight):
        if availHeight >= FULL_FRAME_HEIGHT - 1:
            return super().split(availWidth, availHeight)
        # Start normal rows on the next page. Split inside a row only if it
        # is still too large when it reaches a fresh page.
        self.splitInRow = 0
        try:
            parts = super().split(availWidth, availHeight)
        finally:
            self.splitInRow = 1
        for part in parts:
            part.splitInRow = 1
        return parts


def draw_page(canvas, _doc):
    width, height = A4
    canvas.saveState()
    canvas.setFillColor(LIME)
    canvas.roundRect(48, height - 36, 12, 12, 3, stroke=0, fill=1)
    canvas.setFillColor(INK)
    canvas.setFont('Helvetica-Bold', 11)
    canvas.drawString(67, height - 33, 'ClearShot')
    canvas.setFillColor(MUTED)
    canvas.setFont('Helvetica', 8)
    canvas.drawRightString(width - 48, height - 33, 'LOCAL EXIF ANALYSIS')
    canvas.setStrokeColor(LINE)
    canvas.line(48, height - 45, width - 48, height - 45)
    canvas.line(48, 38, width - 48, 38)
    canvas.drawString(48, 24, 'ClearShot  /  Forensic EXIF report')
    canvas.drawRightString(width - 48, 24, f'Page {canvas.getPageNumber()}')
    canvas.restoreState()


def report_table(header, rows, widths):
    return ReportTable(
        [[Paragraph(label, COLUMN) for label in header], *rows],
        colWidths=widths, hAlign='LEFT', repeatRows=1, splitInRow=1,
        style=[
            ('BACKGROUND', (0, 0), (-1, 0), GREEN),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, PANEL]),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('LINEBELOW', (0, -1), (-1, -1), .5, LINE),
        ],
    )


def generate_report(records, errors=(), *, sample=False):
    """Build a paginated in-memory PDF without rasterizing any charts."""
    out = io.BytesIO()
    doc = ReportDocument(
        out, pagesize=A4, leftMargin=42, rightMargin=42, topMargin=TOP_MARGIN, bottomMargin=BOTTOM_MARGIN,
        title='ClearShot | Forensic EXIF report', author='ClearShot', pageCompression=1,
    )
    def p(value, style=BODY):
        return Paragraph(pdf_text(value), style)

    body_width = WIDTH - 12
    records = list(records)
    flagged = [(index, record) for index, record in enumerate(records, 1) if record['flags']]
    statuses = Counter(record['integrity_status'] for record in records)
    counts = [('Images reviewed', len(records)), ('Images flagged', len(flagged)),
              ('Baseline matches', statuses['OK']), ('Unreadable entries', len(errors))]
    metrics = LongTable(
        [[(p(f'{value:,}', KPI_VALUE), p(label, SMALL)) for label, value in counts]],
        colWidths=[body_width / 4] * 4, hAlign='LEFT',
        style=[('BACKGROUND', (0, 0), (-1, -1), PANEL), ('VALIGN', (0, 0), (-1, -1), 'TOP'),
               ('TOPPADDING', (0, 0), (-1, -1), 8), ('BOTTOMPADDING', (0, 0), (-1, -1), 5)],
    )
    cameras = Counter(record['camera_model'] for record in records if record['camera_model'] != 'Unknown')
    top_cameras = ', '.join(f'{name} ({count:,})' for name, count in cameras.most_common(3)) or 'Unavailable'
    dates = [record['capture_day'] for record in records if record['capture_day']]
    date_range = 'Unavailable'
    if dates:
        first, last = min(dates), max(dates)
        date_range = first if first == last else f'{first} to {last}'
    stamp = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    story = [
        p('Forensic EXIF report', TITLE), p(f'Generated {stamp}', SMALL),
    ]
    if sample:
        story.append(p('Sample review. The photograph is generated and its camera metadata is simulated.', SMALL))
    story += [
        Spacer(1, 7), metrics,
        p('Metadata coverage', SECTION),
        Coverage([
            ('With EXIF', sum(record['has_exif'] for record in records)),
            ('With usable GPS', sum(record['has_gps'] for record in records)),
            ('Editor tags detected', sum(record['edited_software'] for record in records)),
        ], len(records)),
        Paragraph(f'<b>Most common cameras:</b> {pdf_text(top_cameras)}', BODY),
        Paragraph(f'<b>Recorded capture dates:</b> {pdf_text(date_range)} ({len(dates):,} dated)', BODY),
        Paragraph(
            f"<b>Baseline checks:</b> {statuses['OK']:,} matched, {statuses['MISMATCH']:,} mismatched, "
            f"{statuses['UNVERIFIED']:,} unverified", BODY,
        ),
        CondPageBreak(88), p('Review findings', SECTION),
    ]
    if flagged:
        rows = [
            (p(f"#{index}  {record['filename']}", CELL), p('\n'.join(record['flags']), CELL))
            for index, record in flagged
        ]
        story.append(report_table(('Evidence item', 'Configured indicators'), rows, [body_width * .36, body_width * .64]))
    else:
        story.append(p('No configured indicators were triggered.'))
    if errors:
        story.extend([
            CondPageBreak(88), p('Unreadable entries', SECTION),
            report_table(('Source entry', 'Reason'), [(p(name, CELL), p(reason, CELL)) for name, reason in errors],
                         [body_width * .36, body_width * .64]),
        ])
    story.extend([CondPageBreak(107), p('Evidence inventory', SECTION)])
    if records:
        inventory = []
        for index, record in enumerate(records, 1):
            capture = ' '.join(filter(None, (record['date_taken'], record['offset_original']))) or 'Time unavailable'
            details = f"{record['format']} | {record['width']} x {record['height']} px | {record['size_bytes']:,} bytes"
            file_cell = Paragraph(
                f"<b>#{index}  {pdf_text(record['filename'])}</b><br/>{pdf_text(details)}<br/>"
                f"{pdf_text(record['camera_model'])} | {pdf_text(capture)}",
                CELL,
            )
            hash_cell = Paragraph(
                f"<b>{pdf_text(record['integrity_status'])}</b><br/>"
                f'SHA-256<br/><font name="Courier" size="8">{pdf_text(record["sha256"])}</font><br/>'
                f'MD5 <font name="Courier" size="8">{pdf_text(record["md5"])}</font>',
                CELL,
            )
            inventory.append((file_cell, hash_cell))
        story.append(report_table(('File and capture details', 'Baseline status and whole-file hashes'),
                                  inventory, [body_width - 326, 326]))
    else:
        story.append(p('No readable evidence files are present.'))
    story += [
        CondPageBreak(94), p('Reading this report', SECTION),
        p('Review indicators are leads for follow-up. A baseline match indicates byte agreement with the supplied reference. '
          'EXIF timestamps can lack a time zone, and missing metadata can reflect capture settings or privacy stripping.', SMALL),
        p('ClearShot processes files locally. Some characters outside the PDF font appear as Unicode escapes. '
          'Use the full metadata JSON for exact text.', SMALL),
    ]
    doc.build(story, onFirstPage=draw_page, onLaterPages=draw_page)
    return out.getvalue()
