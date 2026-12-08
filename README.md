# ClearShot

<p align="center">
  <strong>A calm, forensic workspace for understanding what is really inside an image.</strong><br>
  Inspect metadata, verify file integrity, review evidence, and export a polished report.
</p>

<p align="center">
  <a href="https://clearshot-cicyex26lf2ggavw64mld3.streamlit.app/?embed=true"><strong>Open the live app →</strong></a>
  ·
  <a href="https://clearshot-cicyex26lf2ggavw64mld3.streamlit.app/">Open full Streamlit view</a>
</p>

![ClearShot landing page](docs/screenshots/clearshot-home.png)

## What ClearShot does

ClearShot is a modern Streamlit EXIF and image-evidence inspector for photographers, investigators, journalists, archivists, and anyone who needs a dependable answer about an image file.

It keeps the workflow focused: choose a photo or folder, inspect the evidence, review warnings, and export the result.

## Features

### Image and folder review

- Analyze one image or scan a complete local folder.
- Supports JPEG, MPO (iPhone dual-camera), PNG, TIFF, and HEIC/HEIF inputs.
- Orientation-corrected previews with file size and pixel dimensions.
- Clear handling for unreadable, unsupported, or empty inputs.

### EXIF and camera evidence

- Camera make, model, lens, focal length, ISO, aperture, shutter speed, and capture time.
- GPS coordinates with privacy-aware online/offline map options.
- Raw decoded EXIF tag inspection for deeper forensic review.
- Parser notes and missing-metadata indicators instead of silently hiding gaps.

### Integrity and provenance

- SHA-256 and MD5 fingerprints for each reviewed file.
- EXIF payload fingerprints to help detect metadata changes.
- Filesystem timestamps and modification history.
- Optional baseline manifest comparison with integrity findings.

### Reports and exports

- **Image inventory CSV** — one structured row per image.
- **Raw EXIF tags CSV** — one row per decoded tag.
- **Full metadata JSON** — complete machine-readable evidence.
- **Hash manifest JSON** — compact integrity manifest for later comparison.
- **Forensic PDF report** — branded summary, coverage bars, findings, unreadable entries, hashes, and evidence inventory.
- Formula-injection-safe CSV values and UTF-8 output for spreadsheet compatibility.

## Workspace tour

![ClearShot workspace](docs/screenshots/clearshot-workspace.png)

The workspace is organized into focused views:

- **Overview** — preview, dimensions, format, and core file attributes.
- **Camera** — capture settings and camera/lens details.
- **Location** — GPS availability, coordinates, and map controls.
- **Integrity** — hashes, baseline comparisons, and review flags.
- **History** — filesystem and metadata timestamps.
- **Change source or rescan** — switch between files, folders, and manifests without restarting the app.

## Export options

![ClearShot export options](docs/screenshots/clearshot-exports.png)

The Export menu keeps downloads together and generates expensive reports only when requested. The PDF is designed for review and sharing, while JSON preserves the most complete structured record.

## Run locally

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
streamlit run app.py
```

Then open the local URL printed by Streamlit.

## Deploy with Streamlit

ClearShot is deployed from the `main` branch through Streamlit Community Cloud:

1. Connect your GitHub account to Streamlit Community Cloud.
2. Select `Nagarjun04/ClearShot`.
3. Set the entrypoint to `app.py`.
4. Keep `requirements.txt` in the repository root.

The public app is available here:

**[Launch ClearShot live →](https://clearshot-cicyex26lf2ggavw64mld3.streamlit.app/?embed=true)**

The `?embed=true` link is the clean presentation view without the normal Streamlit/GitHub toolbar. The full hosted view is also available at the [direct app URL](https://clearshot-cicyex26lf2ggavw64mld3.streamlit.app/).

## Privacy and safe handling

- Uploaded images are analyzed in the active Streamlit session.
- Local folder paths refer to the machine running the app; on the hosted app, use file upload.
- GPS coordinates can be sensitive. Review location data before sharing exports.
- Do not commit private images, generated reports, credentials, or `.streamlit/secrets.toml`.
- `.gitignore` excludes virtual environments, caches, logs, and generated report files.

## Project structure

```text
ClearShot/
├── app.py                     # Streamlit interface and review workflow
├── exports.py                 # CSV, JSON, and PDF generation
├── clearshot.css              # App-specific visual polish
├── requirements.txt           # Runtime dependencies
├── .streamlit/config.toml     # Theme, fonts, and viewer chrome settings
├── static/                    # Local fonts and sample image
└── docs/screenshots/          # README product screenshots
```

## License

No license has been selected yet. Add one before accepting external contributions or redistributing the project.
