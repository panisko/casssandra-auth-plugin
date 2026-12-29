IMAGE_NAME ?= cassandra-rest-auth
TAG ?= latest

.PHONY: build run stop clean push

build:
	podman build --platform linux/amd64,linux/arm64 -t $(IMAGE_NAME):$(TAG) .

build-local:
	podman build -t $(IMAGE_NAME):$(TAG) .

run:
	podman-compose up -d

stop:
	podman-compose down

clean:
	mvn clean
