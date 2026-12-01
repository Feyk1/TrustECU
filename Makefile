# TrustECU — top-level build and run targets.
#
# The firmware build and the QEMU boot run inside the pinned Docker image
# (docker/Dockerfile). `docker` must be available to the calling user.

DOCKER_IMAGE ?= trustecu/toolchain:1.0
ARGS ?=

.PHONY: help deps docker-image build boot run demo test check clean

help:
	@echo "TrustECU targets:"
	@echo "  deps         fetch and pin TF-M/tf-m-tests/tf-m-extras into build/deps"
	@echo "  docker-image build the pinned toolchain image ($(DOCKER_IMAGE))"
	@echo "  build        build BL2 + TF-M + NS (secure + non-secure) firmware"
	@echo "  boot         boot QEMU mps2-an521 and capture artifacts/boot.log"
	@echo "  run          start QEMU and the CLI (ARGS=\"state|attest|auth|calibrate|replay|forge|reset|watch\")"
	@echo "  demo         start QEMU + the dashboard on http://127.0.0.1:8000 (B04)"
	@echo "  test         build + host contract tests + QEMU end-to-end + isolation"
	@echo "  attack       build + B07 attack suite (evidence in artifacts/attack/)"
	@echo "  check        documentation and hygiene gate (scripts/check.sh)"
	@echo "  clean        remove build/ and artifacts/"

deps:
	bash scripts/fetch-deps.sh

docker-image:
	sg docker -c "docker build -t $(DOCKER_IMAGE) -f docker/Dockerfile docker" \
		|| docker build -t $(DOCKER_IMAGE) -f docker/Dockerfile docker

build:
	bash scripts/build.sh

boot:
	bash scripts/boot.sh

run: build
	bash scripts/run.sh $(ARGS)

demo: build
	bash scripts/demo.sh

test: build
	bash scripts/test.sh

attack: build
	bash scripts/attack.sh $(ARGS)

check:
	bash scripts/check.sh

clean:
	rm -rf build/ artifacts/
