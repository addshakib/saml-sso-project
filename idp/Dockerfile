FROM python:3.12-slim-bookworm
# pysaml2 calls the xmlsec1 binary for XML signing / encryption
RUN apt-get update && apt-get install -y --no-install-recommends xmlsec1 libxmlsec1-openssl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV XMLSEC_BINARY=/usr/bin/xmlsec1 PYTHONUNBUFFERED=1
EXPOSE 8000
# ONE worker: the demo keeps pending requests in memory
CMD ["gunicorn", "-b", "0.0.0.0:8000", "--workers", "1", "--threads", "4", "app:app"]
