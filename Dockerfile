# One image for every stage: collect, assess, review, intel.
#   docker build -t qsentinel .
#   docker build -t qsentinel:llm --build-arg EXTRAS="[llm]" .   # with the Claude client
FROM python:3.12-slim
LABEL org.opencontainers.image.source="https://github.com/ch4r10t33r/qsentinel" \
      org.opencontainers.image.description="Post-quantum readiness assessment"

ARG EXTRAS=""
WORKDIR /src
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir ".${EXTRAS}" \
    && useradd --uid 10001 --create-home qsentinel \
    && mkdir /work && chown 10001 /work \
    && rm -rf /src

# Unprivileged: the collector only opens outbound connections and reads mounted files.
USER 10001
WORKDIR /work
ENTRYPOINT ["qsentinel"]
