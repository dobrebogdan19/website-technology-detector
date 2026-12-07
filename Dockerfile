FROM apify/actor-python-playwright:3.12
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY . ./
# GPL-3.0 fingerprints (enthec/webappanalyzer, pinned commit) are downloaded at build time, not stored in the repo
RUN python -m src.fingerprints /usr/src/app/fingerprints
RUN python -m compileall -q src
CMD ["python", "-m", "src"]
