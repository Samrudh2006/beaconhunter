# BeaconHunter in a container: the CLI over a directory of captures.
#
#   docker build -t beaconhunter .
#   docker run --rm -v "$PWD/pcaps:/data:ro" beaconhunter analyze capture.pcap
#   docker run --rm -v "$PWD/pcaps:/data:ro" -v "$PWD/cases:/cases" \
#     beaconhunter watch /data --cases /cases/cases.json
#   docker run --rm -v "$PWD/pcaps:/data:ro" \
#     beaconhunter analyze capture.pcap --json - > analysis.json
#
# Writing the JSON into a mounted directory needs that directory to be writable
# by the container's user, which is uid 10001 and not yours. Either redirect the
# JSON from stdout as above, or make the mount writable - `chown 10001 out/` on
# the host, or `--user "$(id -u):$(id -g)"` on the run. The first container run
# in CI failed with "Permission denied: '/out/analysis.json'" because the
# documented example mounted a directory the container could not write to.
#
# The image is a Python base plus this source tree. The engine has no
# dependency outside the standard library, so there is no compiler, no
# libpcap, no database and no wheel to build here: `pip install .` installs one
# package and nothing else. The intel tables under data/ are left out of the
# image - they are 11 MB and `beaconhunter fetch-intel` downloads them into a
# volume when an analyst wants the popularity discount and the ASN table.
#
# It runs as an unprivileged user with the captures mounted read-only, and the
# working directory is /data, so a capture is named by its path inside the
# mount rather than by a path on the host.
FROM python:3.12-slim

LABEL org.opencontainers.image.title="BeaconHunter" \
      org.opencontainers.image.description="C2 beacon, session, DNS-tunnel and JA3 detection over packet captures" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/Samrudh2006/beaconhunter"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY beaconhunter ./beaconhunter

RUN pip install --no-cache-dir . \
 && useradd --create-home --uid 10001 analyst \
 && rm -rf /app

USER analyst
WORKDIR /data
ENTRYPOINT ["beaconhunter"]
CMD ["--help"]
