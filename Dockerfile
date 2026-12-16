# syntax=docker/dockerfile:1
FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    MPLCONFIGDIR=/tmp/matplotlib

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        tshark \
        ca-certificates \
    && echo 'deb http://deb.debian.org/debian bookworm-backports main' > /etc/apt/sources.list.d/backports.list \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        -t bookworm-backports suricata \
    && rm -f /etc/apt/sources.list.d/backports.list \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 tmh \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin tmh

WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY main.py /app/main.py
COPY config.json /app/config.json
COPY tmh /app/tmh
COPY examples /app/examples
COPY README.md THIRD_PARTY_NOTICES.md /app/

RUN mkdir -p /workspace/input /workspace/profiles /workspace/cache /workspace/reports \
    && chown -R 10001:10001 /workspace /tmp

USER 10001:10001
VOLUME ["/workspace/cache", "/workspace/reports", "/workspace/profiles"]

ENTRYPOINT ["python", "main.py"]
CMD ["--help"]

FROM runtime AS test
USER root
COPY requirements-dev.txt /app/requirements-dev.txt
RUN pip install --no-cache-dir -r /app/requirements-dev.txt
COPY tests /app/tests
COPY pyproject.toml /app/pyproject.toml
COPY run.sh /app/run.sh
ENV COVERAGE_FILE=/tmp/.coverage \
    PYTEST_ADDOPTS="-p no:cacheprovider"
USER 10001:10001
ENTRYPOINT ["python", "-m", "pytest"]
CMD ["-v"]
