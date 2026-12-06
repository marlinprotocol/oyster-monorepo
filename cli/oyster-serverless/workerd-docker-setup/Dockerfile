FROM ubuntu:22.04

ARG TARGETARCH

RUN apt-get update -y
RUN apt-get install apt-utils -y
RUN apt-get install wget -y
RUN apt-get autoclean && apt-get autoremove
RUN rm -rf /var/lib/apt/lists/*

WORKDIR /app

# workerd runtime binary: the same file the executors run
# (serverless/executor/runtime/workerd), pinned to a commit and checked
ARG WORKERD_URL=https://github.com/marlinprotocol/oyster-monorepo/raw/6379fce6693d6860a13c2d93c776730071f1872e/serverless/executor/runtime/workerd
ARG WORKERD_SHA256=a08897ce5f8dee3b81430ca5d7261859868ce409fb9c9b8819105014908ceab1
RUN wget -O workerd "$WORKERD_URL" && echo "$WORKERD_SHA256  workerd" | sha256sum -c - && chmod +x workerd

# Copy your capnp configuration file into the container
COPY config.capnp ./

# Entry point
ENTRYPOINT [ "/bin/sh", "-c", "/app/workerd serve /app/config.capnp --verbose"]
