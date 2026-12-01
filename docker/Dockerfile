# TrustECU — build and runtime image (ADR-001)
#
# Pins the Arm GNU toolchain, QEMU, CMake/Ninja and the Python tooling that the
# TF-M v2.3.1 build needs (imgtool, manifest and kconfig tools). TF-M, MCUboot,
# tf-m-tests and tf-m-extras are NOT baked in: they are pinned and fetched by
# scripts/fetch-deps.sh, so the image stays small and reviewable.
#
# Rebuild:  make docker-image
# The resolved tool versions are recorded in docker/VERSIONS.md after a build.

FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b

ARG TZ=UTC
ENV DEBIAN_FRONTEND=noninteractive \
    TZ=${TZ} \
    LC_ALL=C.UTF-8 \
    LANG=C.UTF-8

# Build and emulation toolchain. The security-relevant pieces (Arm GNU
# toolchain, QEMU, CMake, Ninja) are pinned exactly; general build tools are
# left to the base image and recorded in VERSIONS.md.
# qemu-system-arm 8.2.2 provides the mps2-an521 (Cortex-M33) machine.
RUN apt-get update -o Acquire::Retries=3 && apt-get install -y --no-install-recommends \
        git \
        cmake=3.28.3-1build7 \
        ninja-build=1.11.1-2 \
        qemu-system-arm=1:8.2.2+ds-0ubuntu1.18 \
        python3 \
        python3-pip \
        python3-venv \
        build-essential \
        pkg-config \
        ca-certificates \
        curl \
        xz-utils \
    && rm -rf /var/lib/apt/lists/*

# Official Arm GNU Toolchain 13.2.rel1, pinned by SHA-256. TF-M v2.3.x
# explicitly rejects the Ubuntu-packaged gcc-arm-none-eabi (its version string
# carries the Ubuntu epoch prefix), so we install the official release instead.
# This meets the TF-M minimum of 12.2.Rel1.
ARG ARM_GNU_TOOLCHAIN_URL="https://developer.arm.com/-/media/Files/downloads/gnu/13.2.rel1/binrel/arm-gnu-toolchain-13.2.Rel1-x86_64-arm-none-eabi.tar.xz"
ARG ARM_GNU_TOOLCHAIN_SHA256="6cd1bbc1d9ae57312bcd169ae283153a9572bd6a8e4eeae2fedfbc33b115fdbb"
RUN curl -sSL -o /tmp/arm-gnu-toolchain.tar.xz "${ARM_GNU_TOOLCHAIN_URL}" \
    && echo "${ARM_GNU_TOOLCHAIN_SHA256}  /tmp/arm-gnu-toolchain.tar.xz" | sha256sum -c - \
    && mkdir -p /opt/arm-gnu-toolchain \
    && tar -xJf /tmp/arm-gnu-toolchain.tar.xz -C /opt/arm-gnu-toolchain --strip-components=1 \
    && rm /tmp/arm-gnu-toolchain.tar.xz
ENV PATH="/opt/arm-gnu-toolchain/bin:${PATH}"

# Python dependencies for the TF-M build tooling. The TF-M package itself is
# installed per-build with `pip install --no-deps -e <tfm>` (see scripts/build.sh);
# these are the transitive deps that command needs, without the heavy optional
# packages (libclang, pandas, numpy) that only the RSE/docs tools require.
RUN pip3 install --break-system-packages --no-cache-dir \
        "imgtool>=2.1.0,<3.0.0" \
        "cryptography>=42" \
        "cbor2>=5.6.5,<6.0.0" \
        "click>=8.1.8,<9.0.0" \
        "pyyaml>=6.0.2" \
        "intelhex>=2.3.0" \
        "ecdsa>=0.19.1,<0.20.0" \
        "jsonschema>=4.23.0" \
        "jinja2>=3.1.6" \
        "pyasn1>=0.6.1" \
        "kconfiglib>=14.1.0" \
        "networkx>=3.1" \
        "pyelftools>=0.32" \
        "rich>=13.9.4" \
        "libclang>=18.1.1,<19.0.0"

# Initial Attestation Token verifier (B06). Pinned to the tf-m-tools commit
# that carries the TF-Mv2.3.1 tag, so the token produced by the pinned TF-M
# release is verified by the matching verifier. `cbor2` is kept below 6.0.0
# because pycose 1.1.0 imports the legacy `_cbor2` extension.
ARG IAT_VERIFIER_REPO="https://github.com/TrustedFirmware-M/tf-m-tools.git"
ARG IAT_VERIFIER_REF="7e3772b096e00986524101b621d6cb945c95309e"
RUN pip3 install --break-system-packages --no-cache-dir \
        "pycose==1.1.0" \
        "pyyaml-include>=2.2" \
    && pip3 install --break-system-packages --no-cache-dir --no-deps \
        "git+${IAT_VERIFIER_REPO}@${IAT_VERIFIER_REF}#subdirectory=iat-verifier"

# Host dashboard (B04, ADR-007): FastAPI + uvicorn + websockets. `httpx` backs
# the FastAPI TestClient used by the host tests.
RUN pip3 install --break-system-packages --no-cache-dir \
        "fastapi==0.115.6" \
        "uvicorn==0.34.0" \
        "websockets==14.1" \
        "httpx==0.28.1"

WORKDIR /work
CMD ["/bin/bash"]
