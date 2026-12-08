# ClearShot

ClearShot is a modern Streamlit workspace for inspecting image metadata, reviewing EXIF evidence, checking file integrity, and exporting structured CSV, JSON, and PDF reports.

## Run locally

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
streamlit run app.py
```

## Deploy

Deploy `app.py` from this repository with [Streamlit Community Cloud](https://streamlit.io/cloud). The app uses only the packages listed in `requirements.txt` and keeps uploaded files in the active session.

For a clean, presentation-ready view without the Streamlit/GitHub app chrome, open the deployed URL with `?embed=true`.

## Privacy

Uploaded images are analyzed in the running Streamlit session. Do not commit private images, generated reports, credentials, or `.streamlit/secrets.toml` to the repository.
