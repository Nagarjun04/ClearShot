"""ClearShot – local forensic EXIF triage. Python 3.10+.
Run: streamlit run app.py --server.address 127.0.0.1 --browser.gatherUsageStats false
Never edits evidence. Metadata and indicators are not proof of authenticity.
"""
import os
os.environ.setdefault('STREAMLIT_BROWSER_GATHER_USAGE_STATS', 'false')
os.environ.setdefault('STREAMLIT_SERVER_ADDRESS', '127.0.0.1')

import base64
import hashlib
import io
import json
import math
import re
import warnings
from datetime import datetime, timezone
from pathlib import Path
from collections.abc import Mapping

import pandas as pd
import streamlit as st
from PIL import Image, ExifTags, ImageOps
from pillow_heif import register_heif_opener
import exifread
import plotly.express as px

from exports import export_csv, export_tags_csv, generate_report

register_heif_opener()
APP_DIR = Path(__file__).resolve().parent
SAMPLE_PHOTO = APP_DIR / 'static' / 'coastal-study.jpg'
# iPhone dual-camera photos can be JPEG containers whose detected Pillow
# format is MPO (Multi-Picture Object). They still carry normal EXIF data and
# should be reviewed as the primary image instead of being rejected as corrupt.
EXTENSIONS = {'.jpg', '.jpeg', '.png', '.tif', '.tiff', '.heic', '.mpo'}
FORMATS = {'JPEG', 'MPO', 'PNG', 'TIFF', 'HEIF', 'HEIC'}
EDITORS = ('photoshop', 'lightroom', 'instagram', 'snapseed')
NO_EXIF = "No EXIF data found. This image may have been stripped or shot on a device that doesn't embed metadata."
PRIVACY_DETAIL = ('Analysis runs in a local Python server, not in a cloud service. '
                  'Optional online map tiles and external map links can disclose location and IP address to their providers.')


def json_value(value):
    """Retain readable values, including rational numbers and binary tags."""
    if isinstance(value, bytes):
        return {'encoding': 'base64', 'data': base64.b64encode(value).decode('ascii')}
    if isinstance(value, Mapping):
        return {str(k): json_value(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [json_value(v) for v in value]
    if isinstance(value, (float, int, bool, str)) or value is None:
        return str(value) if isinstance(value, float) and not math.isfinite(value) else value
    if hasattr(value, 'numerator') and hasattr(value, 'denominator'):
        return f'{value.numerator}/{value.denominator}'
    return str(value)


def clean(value):
    if value is None:
        return ''
    if isinstance(value, bytes):
        value = value.decode('utf-8', errors='replace')
    return ' '.join(str(value).replace('\x00', '').split())


def normalize_camera(value):
    """Case-insensitive grouping while preserving familiar model acronyms."""
    text = clean(value).lower()
    if not text:
        return 'Unknown'
    text = text.title()
    text = re.sub(r'\b(eos|dslr|slr|iv|iii|ii|vi|vii|ix|xr|xs|se|rx|zv)\b', lambda m: m.group().upper(), text, flags=re.I)
    text = re.sub(r'\b(\d+[a-z]|[a-z]+\d+[a-z0-9]*)\b', lambda m: m.group().upper(), text, flags=re.I)
    return text.replace('Iphone', 'iPhone').replace('Ipad', 'iPad').replace('Gopro', 'GoPro')


def number(v):
    if isinstance(v, str) and '/' in v:
        a, b = v.split('/', 1)
        return float(a) / float(b)
    return float(v)


def convert_dms_to_decimal(lat, lon, ref):
    """Convert DMS triples to signed decimals. ref = (N/S, E/W).
    Reject malformed fractions, invalid references, and out-of-range DMS.
    (0, 0) is handled separately as a suspicious placeholder, not impossible geography.
    """
    if isinstance(ref, Mapping):
        ref = (ref.get('GPSLatitudeRef'), ref.get('GPSLongitudeRef'))
    if len(ref) != 2:
        raise ValueError('Expected latitude and longitude references.')
    def convert(parts, direction, positive, negative, limit):
        if len(parts) != 3:
            raise ValueError('Expected three DMS components.')
        d, m, s = map(number, parts)
        direction = clean(direction).upper()
        if direction not in (positive, negative):
            raise ValueError('Missing or invalid hemisphere reference.')
        if not all(math.isfinite(x) for x in (d, m, s)) or not (0 <= d <= limit and 0 <= m < 60 and 0 <= s < 60):
            raise ValueError('GPS components are out of range.')
        result = d + m / 60 + s / 3600
        if result > limit:
            raise ValueError('GPS coordinate is out of range.')
        return -result if direction == negative else result
    return convert(lat, ref[0], 'N', 'S', 90), convert(lon, ref[1], 'E', 'W', 180)


def dms_text(parts, ref):
    try:
        d, m, s = map(number, parts)
        return f'{d:g}° {m:g}′ {s:.4f}″ {clean(ref).upper()}'
    except (ValueError, TypeError, ZeroDivisionError):
        return 'Unavailable'


def digest(data):
    return {'md5': hashlib.md5(data, usedforsecurity=False).hexdigest(),
            'sha256': hashlib.sha256(data).hexdigest()}


def parse_date(value, offset=None):
    text = clean(value)
    if not text:
        return None
    try:
        dt = datetime.strptime(text, '%Y:%m:%d %H:%M:%S')
    except ValueError:
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return None
    if dt.tzinfo is None and clean(offset):
        try:
            dt = datetime.fromisoformat(dt.isoformat() + clean(offset))
        except ValueError:
            pass
    return dt


def iso_utc(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat(timespec='seconds')


def filesystem_info(path):
    stat = path.stat()
    birth = getattr(stat, 'st_birthtime', None)
    if birth is None and os.name == 'nt':
        birth = stat.st_ctime
    return {'filesystem_created_utc': iso_utc(birth) if birth is not None else None,
            'filesystem_modified_utc': iso_utc(stat.st_mtime)}


def named_tags(mapping, names):
    return {names.get(key, f'Tag_0x{key:04X}' if isinstance(key, int) else str(key)): val for key, val in mapping.items()}


def read_exif(image, data):
    """Read IFD0, EXIF, GPS, interoperability and supplemental ExifRead tags.
    EXIF readers cannot guarantee decoding of proprietary/encrypted maker notes.
    """
    tags, issues = {}, []
    gps = {}
    try:
        exif = image.getexif()
        tags['IFD0'] = named_tags(exif, ExifTags.TAGS)
        for tag_id, name, names in ((34665, 'EXIF', ExifTags.TAGS), (34853, 'GPS', ExifTags.GPSTAGS), (40965, 'Interop', {1: 'InteroperabilityIndex', 2: 'InteroperabilityVersion'})):
            try:
                nested = exif.get_ifd(tag_id)
                if nested:
                    tags[name] = named_tags(nested, names)
                    if name == 'GPS':
                        gps = tags[name]
            except KeyError as exc:
                # Pillow can raise for an absent EXIF or Interop pointer.
                if name != 'Interop' or exc.args not in ((34665,), (40965,)):
                    issues.append(f'{name} IFD could not be fully decoded: {exc}')
            except Exception as exc:
                issues.append(f'{name} IFD could not be fully decoded: {exc}')
        # TIFF may carry technical tags in its primary directory even without EXIF.
        if hasattr(image, 'tag_v2'):
            tags['TIFF'] = named_tags(image.tag_v2, ExifTags.TAGS)
    except Exception as exc:
        issues.append(f'Pillow EXIF decoding incomplete: {exc}')
    try:
        supplemental = exifread.process_file(io.BytesIO(data), details=True)
        tags['ExifRead'] = {str(k): str(v) for k, v in supplemental.items()}
        # Use the secondary reader as fallback for fields Pillow could not decode.
        for k, tag in supplemental.items():
            if k.startswith('EXIF '):
                tags.setdefault('EXIF', {}).setdefault(k[5:], str(tag))
            elif k.startswith('Image '):
                tags.setdefault('IFD0', {}).setdefault(k[6:], str(tag))
            elif k.startswith('GPS '):
                values = getattr(tag, 'values', None)
                gps.setdefault(k[4:], values if k[4:] in ('GPSLatitude', 'GPSLongitude') else str(tag))
        if gps:
            tags['GPS'] = gps
    except Exception as exc:
        issues.append(f'ExifRead supplemental decoding incomplete: {exc}')
    return tags, gps, issues


def meaningful_exif(tags, raw):
    if raw or tags.get('EXIF') or tags.get('GPS') or tags.get('Interop'):
        return True
    # TIFF baseline dimensions/compression are not capture EXIF on their own.
    capture_fields = {'Make', 'Model', 'DateTime', 'DateTimeOriginal', 'Software', 'Artist', 'Copyright', 'LensModel', 'ExposureTime', 'FNumber', 'ISOSpeedRatings', 'PhotographicSensitivity', 'UserComment'}
    return bool(capture_fields.intersection(tags.get('IFD0', {})))


def verify_integrity(record, manifest):
    """Compare like-for-like hashes to an independently acquired reference.
    A fresh file hash alone is NOT evidence of authenticity. EXIF payload and
    entire-file bytes differ by design and must never be compared to each other.
    """
    expected = manifest.get(record['filename'])
    if expected is None:
        return 'UNVERIFIED', ['No trusted baseline for this file.']
    if isinstance(expected, str):
        expected = {'sha256': expected}
    if not isinstance(expected, dict):
        return 'UNVERIFIED', ['Invalid baseline entry.']
    compared, mismatches, unavailable = [], [], []
    for key, length in [('md5', 32), ('sha256', 64), ('exif_payload_md5', 32), ('exif_payload_sha256', 64)]:
        if key not in expected:
            continue
        value = expected[key]
        if not isinstance(value, str) or not re.fullmatch(rf'[0-9a-fA-F]{{{length}}}', value):
            unavailable.append(f'{key}: invalid reference digest')
        elif not record.get(key):
            unavailable.append(f'{key}: current digest unavailable')
        else:
            compared.append(key)
            if record[key] != value.lower():
                mismatches.append(f'{key}: reference hash mismatch')
    if mismatches:
        return 'MISMATCH', mismatches + unavailable
    if unavailable or not compared or not any(k in compared for k in ('sha256', 'md5')):
        return 'UNVERIFIED', unavailable + ['A complete whole-file reference comparison is required for OK.']
    return 'OK', ['Matched reference: ' + ', '.join(compared)]


def analyze_image(filename, data, manifest=None, file_info=None):
    """Read source bytes without modifying the evidence; return record and preview."""
    record = {'filename': filename, 'size_bytes': len(data), **digest(data), **(file_info or {})}
    flags, notes = [], []
    with warnings.catch_warnings():
        warnings.simplefilter('error', Image.DecompressionBombWarning)
        with Image.open(io.BytesIO(data)) as im:
            if im.format not in FORMATS:
                raise ValueError(f'Unsupported actual image format: {im.format}')
            im.load()  # Reject corrupt/truncated pixel data; PNG EXIF can load lazily.
            record.update(format=im.format, width=im.width, height=im.height,
                          frame_count=getattr(im, 'n_frames', 1))
            tags, gps, parse_issues = read_exif(im, data)
            raw = im.info.get('exif')
            has_exif = meaningful_exif(tags, raw)
            record['has_exif'] = has_exif
            if isinstance(raw, bytes) and raw:
                record.update({f'exif_payload_{k}': v for k, v in digest(raw).items()})
            else:
                record.update(exif_payload_md5=None, exif_payload_sha256=None)
            # Preview is a small, orientation-corrected derivative; evidence is untouched.
            preview = ImageOps.exif_transpose(im).convert('RGB')
            preview.thumbnail((1200, 1200))
            buf = io.BytesIO()
            preview.save(buf, format='JPEG', quality=85)
    if record['frame_count'] > 1:
        notes.append('Only the primary image/frame is analyzed; additional frames are not inspected.')
    if parse_issues:
        notes.extend(parse_issues)
        flags.append('Metadata decoding incomplete; review parser notes.')
    fields = {**tags.get('TIFF', {}), **tags.get('IFD0', {}), **tags.get('EXIF', {})}
    get = fields.get
    record['camera_model'] = normalize_camera(get('Model'))
    record['camera_make'] = clean(get('Make'))
    record['lens_model'] = clean(get('LensModel') or get('Lens Model'))
    record['iso'] = json_value(get('PhotographicSensitivity') or get('ISOSpeedRatings') or get('ISO Speed Ratings') or get('ISO'))
    record['aperture'] = json_value(get('FNumber'))
    record['shutter_speed'] = json_value(get('ExposureTime'))
    record['focal_length'] = json_value(get('FocalLength'))
    record['date_taken'] = clean(get('DateTimeOriginal'))
    record['date_modified'] = clean(get('DateTime'))
    record['date_digitized'] = clean(get('DateTimeDigitized'))
    record['offset_original'] = clean(get('OffsetTimeOriginal'))
    record['offset_modified'] = clean(get('OffsetTime'))
    record['offset_digitized'] = clean(get('OffsetTimeDigitized'))
    # Edited detection is a provenance hint, not a declaration of manipulation.
    software = set()
    for section, mapping in tags.items():
        for key, value in mapping.items():
            if re.search(r'(?:software|processingsoftware)$', key.replace(' ', ''), re.I):
                if clean(value):
                    software.add(clean(value))
    record['software'] = sorted(software)
    matches = sorted({editor for item in software for editor in EDITORS if editor in item.lower()})
    record['edited_software'] = bool(matches)
    record['editor_matches'] = matches
    if matches:
        flags.append('Editing software tag detected: ' + ', '.join(matches))
    if not has_exif:
        flags.append(NO_EXIF)
    record.update(lat=None, lon=None, latitude_dms=None, longitude_dms=None,
                  gps_present=bool(gps), has_gps=False, gps_issue=None)
    if gps:
        try:
            lat, lon = convert_dms_to_decimal(gps['GPSLatitude'], gps['GPSLongitude'], (gps['GPSLatitudeRef'], gps['GPSLongitudeRef']))
            record.update(lat=lat, lon=lon, latitude_dms=dms_text(gps['GPSLatitude'], gps['GPSLatitudeRef']), longitude_dms=dms_text(gps['GPSLongitude'], gps['GPSLongitudeRef']))
            if lat == 0 and lon == 0:
                record['gps_issue'] = 'GPS data present but coordinates appear invalid (0,0).'
            else:
                record['has_gps'] = True
        except (KeyError, ValueError, TypeError, ZeroDivisionError, OverflowError) as exc:
            record['gps_issue'] = f'GPS data present but incomplete or invalid: {exc}'
    if record['gps_issue']:
        flags.append(record['gps_issue'])
    if record['date_taken'] and not record['has_gps']:
        flags.append('DateTimeOriginal exists but no usable GPS coordinates.')
    dates = {key: parse_date(record[key], record[offset]) for key, offset in [('date_taken', 'offset_original'), ('date_modified', 'offset_modified'), ('date_digitized', 'offset_digitized')]}
    for key, dt in dates.items():
        if record[key] and dt is None:
            flags.append(f'Unparseable timestamp: {key}')
    original = dates['date_taken']
    for key, label in [('date_modified', 'Modification'), ('date_digitized', 'Digitization')]:
        other = dates[key]
        if original and other:
            if (original.tzinfo is None) != (other.tzinfo is None):
                notes.append(f'{label} timestamp not compared: inconsistent timezone information.')
            elif other > original:
                flags.append(f'{label} date > creation/capture date (may reflect normal processing).')
            elif other < original:
                flags.append(f'{label} date < creation/capture date (check clocks and metadata).')
    record['capture_day'] = original.date().isoformat() if original else None
    record['integrity_status'], record['integrity_details'] = verify_integrity(record, manifest or {})
    if record['integrity_status'] == 'MISMATCH':
        flags.extend(record['integrity_details'])
    record.update(tags=json_value(tags), flags=flags, notes=notes)
    return record, buf.getvalue()


def load_manifest(data):
    if data is None:
        return {}
    parsed = json.loads(data.decode('utf-8-sig'))
    if not isinstance(parsed, dict):
        raise ValueError('Manifest must be a JSON object keyed by filename.')
    if 'files' in parsed and isinstance(parsed['files'], dict):
        parsed = parsed['files']
    return {str(k).replace('\\', '/'): v for k, v in parsed.items()}


def unique_name(name, seen):
    name = str(name).replace('\\', '/')
    candidate, i = name, 2
    while candidate in seen:
        candidate = f'{name} [duplicate {i}]'
        i += 1
    seen.add(candidate)
    return candidate


def iter_path(folder, errors):
    """Recursive, read-only traversal. Skip symlinks and unsupported extensions."""
    def on_error(exc):
        errors.append((str(exc.filename or folder), str(exc)))
    for root, dirs, files in os.walk(folder, onerror=on_error, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(root) / d).is_symlink())
        for name in sorted(files):
            path = Path(root) / name
            if path.suffix.lower() not in EXTENSIONS or path.is_symlink():
                continue
            rel = path.relative_to(folder).as_posix()
            try:
                before = path.stat()
                info = filesystem_info(path)
                data = path.read_bytes()
                after = path.stat()
                if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
                    raise ValueError('File changed while being read; retry from a stable evidence copy.')
                yield rel, data, info
            except (OSError, ValueError) as exc:
                errors.append((rel, str(exc)))


def frame_for(records):
    rows = [{**{k: r[k] for k in ('filename', 'camera_model', 'date_taken', 'capture_day', 'has_exif', 'edited_software', 'integrity_status')},
             'has_gps': 'Y' if r['has_gps'] else 'N'} for r in records]
    return pd.DataFrame(rows, columns=['filename', 'camera_model', 'date_taken', 'capture_day', 'has_exif', 'edited_software', 'integrity_status', 'has_gps'])


def statistics(df):
    n = len(df)
    pct = lambda count: round(100 * count / n, 1) if n else 0.0
    return {'total': n, 'gps_pct': pct(df.has_gps.eq('Y').sum()),
            'edited_pct': pct(df.edited_software.sum()), 'no_gps_pct': pct(df.has_gps.eq('N').sum()),
            'no_exif_pct': pct((~df.has_exif.astype(bool)).sum())}


def chart_data(df):
    cameras = df.camera_model.value_counts().sort_values(ascending=False)
    days = df.dropna(subset=['capture_day']).groupby('capture_day').size().sort_index()
    s = statistics(df)
    missing = pd.Series({'No usable GPS': s['no_gps_pct'], 'No EXIF': s['no_exif_pct'], 'Editor tag': s['edited_pct']})
    return cameras, days, missing


def interactive_charts(df):
    cameras, days, missing = chart_data(df)
    fig = px.bar(x=cameras.index.tolist(), y=cameras.tolist(), labels={'x': 'Camera', 'y': 'Images'}, title='Images by camera')
    st.plotly_chart(fig, alt='Image count grouped by detected camera model.')
    if days.empty:
        st.info('No valid capture timestamps were found, so a timeline is not available.', icon=':material/calendar_month:')
    else:
        st.plotly_chart(
            px.line(x=days.index.tolist(), y=days.tolist(), markers=True, labels={'x': 'Capture day (as recorded)', 'y': 'Images'}, title='Photos by capture day'),
            alt='Image count by recorded capture date.',
        )
    fig = px.bar(x=missing.index.tolist(), y=missing.tolist(), labels={'x': 'Indicator', 'y': 'Images (%)'}, title='Metadata indicators')
    fig.update_yaxes(range=[0, 100])
    st.plotly_chart(fig, alt='Share of analyzed images with unavailable GPS, no EXIF, or editing software tags.')
    st.dataframe(
        pd.DataFrame({'Indicator': missing.index, 'Image count': [int(df.has_gps.eq('N').sum()), int((~df.has_exif.astype(bool)).sum()), int(df.edited_software.sum())], 'Percent': missing.values}),
        hide_index=True,
        alt='Counts and percentages for configured metadata indicators.',
    )
    st.caption('Percentages use all successfully analyzed files. Categories can overlap; invalid GPS counts as missing usable GPS.')




def optics_value(value, suffix=''):
    try:
        return f'{number(value):g}{suffix}'
    except (ValueError, TypeError, ZeroDivisionError):
        return clean(value) or 'Unavailable'


def shutter_text(value):
    try:
        v = number(value)
        if 0 < v < 1:
            return f'1/{1/v:.0f} s' if abs(1/v-round(1/v)) < .01 else f'{v:.6g} s'
        return f'{v:g} s'
    except (ValueError, TypeError, ZeroDivisionError):
        return clean(value) or 'Unavailable'


def show_image_tabs(r, preview):
    overview, optics, geo, integrity, history = st.tabs(
        ['Overview', 'Camera', 'Location', 'Integrity', 'History'],
        key='image_sections', on_change='rerun',
    )
    if overview.open:
        with overview:
            left, right = st.columns([1.15, 1])
            with left:
                with st.container(horizontal_alignment='center', border=True):
                    st.image(
                        preview,
                        width=640,
                        alt=f'Orientation-corrected preview for evidence item {r["filename"]}.',
                    )
                    st.caption('Orientation-corrected preview')
            with right:
                with st.container(border=True):
                    st.text(r['filename'])
                    a, b = st.columns(2)
                    a.metric('File size', f"{r['size_bytes']/1024:,.1f} KiB")
                    b.metric('Dimensions', f"{r['width']} × {r['height']}")
                    st.table(
                        {
                            'Format': r['format'],
                            'Capture date / time': (r['date_taken'] + ' ' + r['offset_original']).strip() or 'Unavailable',
                        },
                        border='horizontal',
                        width='stretch',
                        alt='Core file attributes for the selected evidence item.',
                    )
                    with st.expander('Technical identifiers', icon=':material/fingerprint:'):
                        st.caption('Whole-file MD5')
                        st.code(r['md5'], language=None)
                        st.caption('Whole-file SHA-256')
                        st.code(r['sha256'], language=None)
            if not r['has_exif']:
                st.warning(NO_EXIF, icon=':material/warning:')
            raw_tags = st.expander('All readable EXIF tags', icon=':material/data_object:', on_change='rerun')
            if raw_tags.open:
                raw_tags.json(r['tags'], expanded=False)
            if r['notes']:
                with st.expander('Parser notes and limitations', icon=':material/info:'):
                    for note in r['notes']:
                        st.write(note)
    if optics.open:
        with optics:
            st.subheader('Capture equipment', icon=':material/photo_camera:')
            a, b = st.columns(2)
            a.metric('Camera model', r['camera_model'], border=True)
            b.metric('Lens model', r['lens_model'] or 'Unavailable', border=True)
            st.caption(f"Manufacturer: {r['camera_make'] or 'Unavailable'}")
            a, b, c, d = st.columns(4)
            a.metric('ISO', optics_value(r['iso']), border=True)
            b.metric('Aperture', 'f/' + optics_value(r['aperture']) if r['aperture'] else 'Unavailable', border=True)
            c.metric('Shutter', shutter_text(r['shutter_speed']), border=True)
            d.metric('Focal length', optics_value(r['focal_length'], ' mm'), border=True)
            st.caption('Optical warnings are heuristics, not evidence of image manipulation.')
            try:
                if number(r['iso']) >= 1600:
                    st.warning('High ISO → Potential Noise. Modern cameras may still produce clean images.')
            except (ValueError, TypeError, ZeroDivisionError):
                pass
            try:
                if number(r['shutter_speed']) >= 1/30:
                    st.warning('Slow shutter → Potential motion blur (depends on stabilization and subject motion).')
            except (ValueError, TypeError, ZeroDivisionError):
                pass
            try:
                if 0 < number(r['aperture']) <= 2.0:
                    st.info('Wide aperture → Potential shallow depth of field.')
            except (ValueError, TypeError, ZeroDivisionError):
                pass
    if geo.open:
        with geo:
            st.subheader('Location signals', icon=':material/location_on:')
            if r['gps_issue']:
                st.warning(r['gps_issue'], icon=':material/warning:')
            if not r['has_gps']:
                st.info('No usable geolocation is recorded for this image.', icon=':material/location_off:')
            else:
                a, b = st.columns(2)
                a.metric('Latitude', f"{r['lat']:.7f}", border=True)
                b.metric('Longitude', f"{r['lon']:.7f}", border=True)
                st.caption(f"DMS: {r['latitude_dms']} / {r['longitude_dms']}")
                online = st.checkbox(
                    'Enable online OpenStreetMap tiles (shares map area/IP with tile provider)',
                    key=f'online_map_{r["sha256"]}',
                )
                if online:
                    fig = px.scatter_map(lat=[r['lat']], lon=[r['lon']], zoom=13, map_style='open-street-map', height=450)
                    fig.update_traces(marker={'size': 15, 'color': '#D53939'})
                    fig.update_layout(margin=dict(l=0, r=0, t=0, b=0))
                else:
                    fig = px.scatter(x=[r['lon']], y=[r['lat']], labels={'x': 'Longitude', 'y': 'Latitude'}, title='Offline coordinate view (no map tiles)', height=330)
                    fig.update_traces(marker={'size': 14, 'color': '#D53939'})
                    fig.update_xaxes(range=[max(-180, r['lon']-.02), min(180, r['lon']+.02)])
                    fig.update_yaxes(range=[max(-90, r['lat']-.02), min(90, r['lat']+.02)])
                st.plotly_chart(fig, alt='Recorded GPS coordinate for the selected evidence item.')
                st.caption('External links open a separate browser tab and disclose the coordinates to the selected provider.')
                a, b = st.columns(2)
                a.link_button('Open in OpenStreetMap', f"https://www.openstreetmap.org/?mlat={r['lat']}&mlon={r['lon']}#map=16/{r['lat']}/{r['lon']}", icon=':material/open_in_new:', width='stretch')
                b.link_button('Open in Google Maps', f"https://www.google.com/maps/search/?api=1&query={r['lat']},{r['lon']}", icon=':material/open_in_new:', width='stretch')
    if integrity.open:
        with integrity:
            st.subheader('Reference comparison', icon=':material/verified_user:')
            status = r['integrity_status']
            if status == 'OK':
                st.success('File integrity: OK — matches the supplied reference.', icon=':material/check_circle:')
            elif status == 'MISMATCH':
                st.error('File integrity: mismatch — reference comparison failed.', icon=':material/error:')
            else:
                st.warning('File integrity: unverified — no complete trusted comparison.', icon=':material/help:')
            for detail in r['integrity_details']:
                st.write(detail)
            with st.expander('Hash values and payload fingerprints', expanded=True, icon=':material/fingerprint:'):
                st.caption('Whole-file MD5 — legacy identification only')
                st.code(r['md5'], language=None)
                st.caption('Whole-file SHA-256 — preferred')
                st.code(r['sha256'], language=None)
                st.caption('EXIF payload MD5 / SHA-256 — parser-exposed payload, when available')
                st.code(r['exif_payload_md5'] or 'Unavailable', language=None)
                st.code(r['exif_payload_sha256'] or 'Unavailable', language=None)
            st.caption('The payload hash is not a whole-file hash. Compare payloads only using the same extraction method and parser version. A match is not proof that the camera metadata is true.')
    if history.open:
        with history:
            st.subheader('Recorded history', icon=':material/history:')
            st.dataframe(
                pd.DataFrame([('Original capture / EXIF creation', (r['date_taken'] + ' ' + r['offset_original']).strip()), ('EXIF modification', (r['date_modified'] + ' ' + r['offset_modified']).strip()), ('EXIF digitization', (r['date_digitized'] + ' ' + r['offset_digitized']).strip()), ('Filesystem creation (UTC)', r.get('filesystem_created_utc')), ('Filesystem modification (UTC)', r.get('filesystem_modified_utc'))], columns=['Event', 'Recorded value']).fillna('Unavailable').replace('', 'Unavailable'),
                hide_index=True,
                alt='EXIF and filesystem timestamps recorded for the selected evidence item.',
            )
            st.caption('Filesystem timestamps are available for local paths only; EXIF timestamps may be local, inaccurate or edited.')
            st.caption(f"Software tags: {'; '.join(r['software']) or 'Unavailable'}")
            if r['flags']:
                for flag in r['flags']:
                    st.warning(flag, icon=':material/warning:')
            else:
                st.success('No configured anomaly indicators were triggered.', icon=':material/check_circle:')


def navigate(screen, sample=False):
    st.session_state.screen = screen
    st.session_state.show_sample = sample


def welcome():
    with st.container(key='cs_hero'):
        story, photo = st.columns([1, 1.12], gap='large', vertical_alignment='center')
        with story:
            st.html(
                '<div class="cs-welcome">'
                '<p class="cs-kicker">Local EXIF inspector</p>'
                '<h1>Behind the <em>image.</em></h1>'
                '<p class="cs-intro">Inspect camera settings, capture times, GPS and file hashes from a photo or an entire folder.</p>'
                '</div>'
            )
            with st.container(key='cs_hero_actions', horizontal=True):
                st.button(
                    'Open workspace', icon=':material/arrow_forward:', icon_position='right',
                    type='primary', key='cs_open', on_click=navigate, args=('workspace',),
                )
                if SAMPLE_PHOTO.is_file():
                    st.button(
                        'Try a sample', key='cs_demo', on_click=navigate, args=('workspace', True),
                    )
        with photo:
            if SAMPLE_PHOTO.is_file():
                st.html(
                    '<figure class="cs-viewfinder">'
                    '<img src="app/static/coastal-study.jpg" alt="A lighthouse on a cliff above breaking waves">'
                    '<span class="cs-corners" aria-hidden="true"></span>'
                    '<figcaption>Coastal study / Sample photograph</figcaption>'
                    '</figure>'
                )
    st.html(
        '<footer class="cs-foot">'
        '<span>JPEG / MPO / PNG / TIFF / HEIC</span>'
        '<span class="cs-local">Files stay on this machine</span>'
        '</footer>'
    )


def source_picker(review):
    with st.container(border=True, key='cs_source_card'):
        st.subheader('Choose evidence')
        scope_col, source_col = st.columns(2)
        with scope_col:
            mode = st.segmented_control(
                'Scope', ['Single image', 'Image folder'], default='Single image',
                required=True, key='evidence_scope', width='stretch',
            )
        folder_mode = mode == 'Image folder'
        with source_col:
            source = st.segmented_control(
                'Source', ['File picker', 'Local path'], default='File picker',
                required=True, key='evidence_source', width='stretch',
            )
        local_path, uploaded = '', None
        if source == 'Local path':
            local_path = st.text_input(
                'Folder path' if folder_mode else 'Image path',
                placeholder=r'C:\Evidence\Photos' if folder_mode else r'C:\Evidence\photo.jpg',
                key=f'path_{mode}',
            ).strip()
            if folder_mode:
                st.caption('Folder scans include subfolders.')
        else:
            uploaded = st.file_uploader(
                'Choose a folder' if folder_mode else 'Choose an image',
                type=None if folder_mode else sorted(extension[1:] for extension in EXTENSIONS),
                accept_multiple_files='directory' if folder_mode else False,
                key=f'upload_{mode}',
            )
        with st.container(horizontal=True, horizontal_alignment='distribute', vertical_alignment='center'):
            with st.popover('Hash baseline', icon=':material/fingerprint:'):
                baseline = st.file_uploader('Trusted hash manifest (JSON)', type=['json'], key='baseline')
                st.caption('Optional. Use an independently recorded baseline keyed by relative filename.')
                st.code('{"photo.jpg": {"sha256": "<64 hex characters>"}}', language='json')
            submitted = st.button(
                'Analyze folder' if folder_mode else 'Analyze image',
                icon=':material/arrow_forward:', icon_position='right', type='primary',
                key='cs_analyze', disabled=not (local_path or uploaded),
            )
        if submitted:
            with st.spinner('Reading metadata and calculating hashes…'):
                next_review = review_source(folder_mode, source, local_path, uploaded, baseline)
            if next_review:
                st.session_state.review = next_review
                st.session_state.show_sample = False
                st.session_state.pop('selected_image', None)
                st.rerun()
            if review:
                st.caption('The inspector below still shows your previous review.')


def review_source(folder_mode, source, local_path, uploaded, baseline):
    try:
        manifest = load_manifest(baseline.getvalue() if baseline else None)
    except (ValueError, UnicodeError) as exc:
        st.error(f'Invalid hash manifest: {exc}')
        return
    errors = []
    if source == 'Local path':
        path_text = local_path.strip().strip('"').strip()
        if not path_text:
            st.error('Enter a file or folder path.')
            return
        try:
            path = Path(os.path.expandvars(path_text)).expanduser()
        except (RuntimeError, ValueError) as exc:
            st.error(f'Invalid local path: {exc}')
            return
        if folder_mode:
            if not path.is_dir():
                st.error('Folder does not exist or is not accessible.')
                return
            items = iter_path(path, errors)
        else:
            if not path.is_file() or path.suffix.lower() not in EXTENSIONS:
                st.error('Select an existing image with a supported extension.')
                return
            try:
                before = path.stat()
                info = filesystem_info(path)
                data = path.read_bytes()
                after = path.stat()
                if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
                    raise ValueError('File changed while being read; retry from a stable evidence copy.')
                items = [(path.name, data, info)]
            except (OSError, ValueError) as exc:
                st.error(f'Cannot read file: {exc}')
                return
    else:
        files = uploaded if folder_mode else [uploaded]
        items = ((f.name, f.getvalue(), {}) for f in files if Path(f.name).suffix.lower() in EXTENSIONS)
    return scan_items(items, manifest, errors, folder_mode)


def scan_items(items, manifest, errors, folder_mode):
    evidence, previews, seen = {}, {}, set()
    for name, data, info in items:
        name = unique_name(name, seen)
        try:
            evidence[name], previews[name] = analyze_image(name, data, manifest, info)
        except Exception as exc:
            errors.append((name, str(exc)))
    if not evidence:
        show_scan_errors(errors, expanded=True)
        st.error('No readable images were found. Check the file type, contents, and access permissions.')
        return None
    return {'evidence': evidence, 'previews': previews, 'errors': errors, 'folder_mode': folder_mode}


def show_scan_errors(errors, expanded=False):
    if errors:
        with st.expander(f'{len(errors)} unreadable or invalid entries', expanded=expanded, icon=':material/warning:'):
            for name, reason in errors:
                st.warning(f'{name}: {reason}', icon=':material/warning:')


def collection_view(records, df):
    stats = statistics(df)
    with st.grid(4, min_column_width=144):
        st.metric('Images', stats['total'], border=True)
        st.metric('Known cameras', df.loc[df.camera_model != 'Unknown', 'camera_model'].nunique(), border=True)
        st.metric('Usable GPS', f"{stats['gps_pct']}%", border=True)
        st.metric('Flagged images', sum(bool(r['flags']) for r in records), border=True)
    inventory = df[['filename', 'camera_model', 'date_taken', 'has_gps']].rename(
        columns={'filename': 'File', 'camera_model': 'Camera', 'date_taken': 'Captured', 'has_gps': 'GPS'}
    )
    st.dataframe(
        inventory, hide_index=True,
        alt='Evidence inventory showing filename, camera model, capture time, and GPS availability.',
    )
    charts = st.expander('Charts and anomaly indicators', icon=':material/monitoring:', on_change='rerun')
    if charts.open:
        with charts:
            interactive_charts(df)
            anomalies = [{'File': r['filename'], 'Reasons': '\n'.join(r['flags'])} for r in records if r['flags']]
            if anomalies:
                st.dataframe(
                    pd.DataFrame(anomalies), hide_index=True,
                    alt='Evidence items with reported indicators and their reasons.',
                )
            else:
                st.success('No configured anomaly indicators were found.')


@st.fragment
def review_exports(review, showing_sample):
    evidence = review['evidence']
    st.caption(f"Files in this review: {len(evidence):,}. Data exports can include precise location.")
    for label, data, filename, mime in (
        ('Image inventory (CSV)', lambda: export_csv(evidence.values()), 'clearshot_metadata.csv', 'text/csv'),
        ('Raw EXIF tags (CSV)', lambda: export_tags_csv(evidence.values()), 'clearshot_exif_tags.csv', 'text/csv'),
        ('Full metadata (JSON)', lambda: json.dumps(evidence, ensure_ascii=False, indent=2),
         'clearshot_metadata.json', 'application/json'),
        ('Hash manifest (JSON)', lambda: json.dumps({
            name: {key: record[key] for key in ('md5', 'sha256')} for name, record in evidence.items()
        }, indent=2), 'clearshot_hash_manifest.json', 'application/json'),
    ):
        st.download_button(label, data, filename, mime, icon=':material/download:', width='stretch', on_click='ignore')
    st.caption('The inventory has one row per image. The raw export has one row per decoded tag.')
    st.subheader('Forensic report')
    if 'report_pdf' not in review and st.button(
        'Generate PDF report', type='primary', icon=':material/picture_as_pdf:', width='stretch', key='cs_report',
    ):
        try:
            with st.spinner('Building report…', show_time=True):
                review['report_pdf'] = generate_report(evidence.values(), review['errors'], sample=showing_sample)
        except Exception as exc:
            st.error(f'Could not generate PDF: {exc}')
    if 'report_pdf' in review:
        st.download_button(
            'Download PDF report', review['report_pdf'], 'clearshot_forensic_report.pdf',
            'application/pdf', icon=':material/download:', width='stretch', on_click='ignore',
        )


def workspace():
    showing_sample = st.session_state.show_sample and SAMPLE_PHOTO.is_file()
    if showing_sample and 'sample_review' not in st.session_state:
        st.session_state.sample_review = scan_items(
            [(SAMPLE_PHOTO.name, SAMPLE_PHOTO.read_bytes(), {})], {}, [], False,
        )
    review = st.session_state.get('sample_review' if showing_sample else 'review')
    if not review:
        st.title('Workspace')
        source_picker(None)
        st.caption('Analysis runs locally. ClearShot reads your original files without modifying them.')
        return

    evidence = review['evidence']
    records = list(evidence.values())
    with st.container(horizontal=True, horizontal_alignment='distribute', vertical_alignment='center'):
        st.title('Workspace', width='content')
        with st.container(key='cs_exports', horizontal=True, width='content'):
            menu = st.popover('Export', icon=':material/download:', key='cs_export_menu', on_change='rerun')
            if menu.open:
                with menu:
                    review_exports(review, showing_sample)
    with st.expander('Change source or rescan', icon=':material/folder_open:'):
        source_picker(review)
    if showing_sample:
        st.caption('Sample review · Generated photograph with simulated camera metadata')
    show_scan_errors(review['errors'])
    section = 'Inspector'
    if review['folder_mode']:
        section = st.segmented_control(
            'Review view', ['Inspector', 'Collection'], default='Inspector', required=True,
            key='review_view', label_visibility='collapsed',
        )
    if section == 'Collection':
        collection_view(records, frame_for(records))
    else:
        selected = next(iter(evidence))
        if len(evidence) > 1:
            selected = st.selectbox('Evidence item', list(evidence), key='selected_image')
        show_image_tabs(evidence[selected], review['previews'][selected])


def main():
    st.set_page_config(page_title='ClearShot · Local EXIF inspector', page_icon=':material/camera:', layout='wide')
    st.session_state.setdefault('screen', 'welcome')
    st.session_state.setdefault('show_sample', False)
    st.html(APP_DIR / 'clearshot.css')
    with st.container(key='cs_shell'):
        with st.container(key='cs_top', horizontal=True, horizontal_alignment='distribute', vertical_alignment='center'):
            st.html('<div class="cs-brand"><span class="cs-mark" aria-hidden="true"></span>ClearShot</div>', width='content')
            if st.session_state.screen == 'welcome':
                st.caption('Private, on-device analysis', width='content')
            else:
                st.button(
                    'Home', icon=':material/arrow_back:', key='cs_home',
                    type='tertiary', on_click=navigate, args=('welcome',),
                )
        if st.session_state.screen == 'welcome':
            welcome()
        else:
            with st.container(key='cs_workspace'):
                workspace()


if __name__ == '__main__':
    main()
