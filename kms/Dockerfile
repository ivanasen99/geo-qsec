# Geo-KMS: FastAPI + liboqs (ML-KEM-768)
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 OQS_INSTALL_PATH=/opt/liboqs
RUN apt-get update && apt-get install -y --no-install-recommends \
        git cmake ninja-build build-essential libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN pip install fastapi "uvicorn[standard]" paho-mqtt cryptography liboqs-python
# Build liboqs now (liboqs-python would otherwise build it on first start) and self-test ML-KEM-768
RUN python -c "import oqs; k=oqs.KeyEncapsulation('ML-KEM-768'); pk=k.generate_keypair(); ct,ss=oqs.KeyEncapsulation('ML-KEM-768').encap_secret(pk); assert k.decap_secret(ct)==ss; print('liboqs OK', oqs.oqs_version())"
WORKDIR /app
COPY geo_kms.py kms_config.json dashboard.html phone.html node.py ./
COPY static ./static
ENV GEOKMS_DATA=/data
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/', timeout=3)" || exit 1
CMD ["uvicorn", "geo_kms:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
