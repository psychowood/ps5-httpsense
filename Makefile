PS5_PAYLOAD_SDK ?= /opt/ps5-payload-sdk
DOCKER_IMAGE ?= ps5-payload-sdk:latest
PS5_HOST ?= 192.168.1.140

CFLAGS_COMMON = -Os -Wall -Wextra -DMG_ARCH=MG_ARCH_UNIX -DMG_TLS=MG_TLS_BUILTIN
SRCS = main.c mongoose.c

.PHONY: all host ps5 test docker-image docker-build deploy clean

all: host

host: $(SRCS)
	gcc $(CFLAGS_COMMON) -Wno-unused-parameter $(SRCS) -o httpsense-host

test: host
	python3 -m unittest discover -s tests -v

ps5: $(SRCS)
	$(PS5_PAYLOAD_SDK)/bin/prospero-clang $(CFLAGS_COMMON) -Wno-unused-parameter $(SRCS) -o httpsense.elf

docker-image:
	docker build -t $(DOCKER_IMAGE) -f Dockerfile.sdk .

docker-build:
	docker run --rm -v "$(CURDIR):/src" -w /src $(DOCKER_IMAGE) make ps5

deploy: httpsense.elf
	nc $(PS5_HOST) 9021 < httpsense.elf

clean:
	rm -f httpsense-host httpsense.elf
