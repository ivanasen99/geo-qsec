# OSNMAlib (pinned) + geoqsec_run.py + bridge.py
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
ARG OSNMA_COMMIT=25aa61de15ea0ffc0bf1bc62ff8214d5898e89e2
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN git clone https://github.com/Algafix/OSNMA.git /opt/OSNMA \
    && cd /opt/OSNMA && git checkout ${OSNMA_COMMIT} \
    && pip install -r requirements.txt
COPY geoqsec_run.py /opt/OSNMA/live_galmon_run/
COPY bridge.py /opt/bridge.py
WORKDIR /opt/OSNMA/live_galmon_run
VOLUME /shared
CMD ["python", "geoqsec_run.py", "--source", "galmon", "--status", "/shared/last_state.json", "--attack-flag", "/shared/attack", "--no-file-logs"]
