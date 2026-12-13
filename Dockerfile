# One image for every stage: collect, assess, review, intel.
#   docker build -t qsentinel .
#   docker build -t qsentinel:llm --build-arg EXTRAS="[llm]" .   # with the Claude client
FROM python:3.12-slim
LABEL org.opencontainers.image.source="https://github.com/ch4r10t33r/qsentinel" \
      org.opencontainers.image.description="Post-quantum readiness assessment"

# The intake serves post-quantum TLS (hybrid ML-KEM key exchange, ML-DSA certificates), which needs the
# image's Python to link OpenSSL 3.5 or later; with an older one the intake refuses to start without
# --allow-classical-tls. Fail the build instead, so a base image change cannot quietly drop it.
RUN python -c "import ssl, sys; sys.exit(0 if ssl.OPENSSL_VERSION_INFO >= (3, 5) else \
    ssl.OPENSSL_VERSION + ' is older than OpenSSL 3.5: no post-quantum TLS')" \
    && python -c "import ssl; print(ssl.OPENSSL_VERSION)"

ARG EXTRAS=""
# The semgrep collector's engine, at the version its tests pin. --build-arg SEMGREP_VERSION="" leaves it out;
# source_code still reads the code, and semgrep targets are then reported as not scanned.
ARG SEMGREP_VERSION=1.188.0
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir ".${EXTRAS}" ${SEMGREP_VERSION:+"semgrep==${SEMGREP_VERSION}"} \
    && useradd --uid 10001 --create-home qsentinel \
    && mkdir /work && chown 10001 /work \
    && rm -rf /src

# Unprivileged: the collector only opens outbound connections and reads mounted files.
USER 10001
WORKDIR /work
# Temporary files and Semgrep's settings, log and caches (kept under HOME) go to /tmp, so the image also
# runs with a read-only root filesystem: docker run --read-only --tmpfs /tmp.
ENV HOME=/tmp TMPDIR=/tmp
ENTRYPOINT ["qsentinel"]
