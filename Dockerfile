# syntax=docker/dockerfile:1
FROM mcr.microsoft.com/dotnet/sdk:8.0 AS dotnet-tools
RUN dotnet tool install ilspycmd --version 9.1.0.7988 --tool-path /opt/ilspy

FROM python:3.13-slim-trixie
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    DOTNET_ROOT=/usr/share/dotnet DATA_DIR=/data BLUTTER_CACHE=/cache/blutter \
    PATH=/opt/buildbin:/usr/share/dotnet:$PATH
RUN apt-get update && apt-get install -y --no-install-recommends \
    openjdk-21-jdk-headless ca-certificates git cmake ninja-build build-essential \
    pkg-config libicu-dev libcapstone-dev libssl3t64 zlib1g \
    && rm -rf /var/lib/apt/lists/*
COPY --from=dotnet-tools /usr/share/dotnet /usr/share/dotnet
COPY --from=dotnet-tools /opt/ilspy /opt/ilspy
COPY scripts/install_tools.py /opt/install_tools.py
RUN python /opt/install_tools.py /opt
ARG BLUTTER_REV=4a60ac648bf448c5a7596437243bcd0b9376fdf0
RUN git init /opt/blutter && git -C /opt/blutter remote add origin https://github.com/worawit/blutter.git \
    && git -C /opt/blutter fetch --depth 1 origin ${BLUTTER_REV} \
    && git -C /opt/blutter checkout --detach FETCH_HEAD \
    && git -C /opt/blutter rev-parse HEAD > /opt/blutter/REVISION \
    && mkdir -p /opt/buildbin /data /cache/blutter \
    && printf '#!/bin/sh\nexec /usr/bin/ninja -j2 "$@"\n' > /opt/buildbin/ninja \
    && chmod 755 /opt/buildbin/ninja \
    && chown -R 10001:10001 /data /cache
# Meta ships the native analyzer as a Linux x86_64 wheel.
RUN python -m venv /opt/mariana && /opt/mariana/bin/pip install --no-cache-dir mariana-trench==1.0.8 packaging
ADD --checksum=sha256:0ae3bbc23e47d2fa5b8e2523a6c0dc0c0d093c2f3bbd2db515c2ff87b1c339c1 https://raw.githubusercontent.com/Sable/android-platforms/master/android-25/android.jar /opt/mariana/android.jar
RUN chmod 644 /opt/mariana/android.jar && printf '%s\n' '#!/bin/sh' 'export PATH=/opt/mariana/bin:$PATH' 'exec /opt/mariana/bin/mariana-trench "$@"' > /usr/local/bin/mariana-trench && chmod 755 /usr/local/bin/mariana-trench && mariana-trench --help >/dev/null
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY accounts*.py collaboration_api.py package_upload.py detector.py apk_profile.py webapp.py jobs.py worker.py decompile.py native_cache.py ./
COPY security_scan ./security_scan
COPY scripts ./scripts
COPY static ./static
USER 10001:10001
EXPOSE 8000
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", "--timeout", "1800", "--access-logfile", "-", "--error-logfile", "-", "webapp:app"]
