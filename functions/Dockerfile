# One image per function. Pick the function with --build-arg FUNCTION=tunnel-rotate|tunnel-token.
#
#   docker buildx build --platform linux/arm64 --build-arg FUNCTION=tunnel-token  -t tunnel-token  .
#   podman build --platform linux/arm64 --build-arg FUNCTION=tunnel-rotate -t tunnel-rotate .
#
# The Fn custom-image contract: the container's entrypoint is the FDK binary. The platform sets
# FN_LISTENER (a unix socket path) and FN_FORMAT=http-stream, and the FDK serves on that socket.
# Nothing else is needed at run time, so the image is a static binary plus CA certificates.
FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.26 AS build
ARG FUNCTION
ARG TARGETOS=linux
ARG TARGETARCH=arm64
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN test -n "$FUNCTION" && test -d "./$FUNCTION" \
 && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/func "./$FUNCTION"

FROM gcr.io/distroless/static-debian12
COPY --from=build /out/func /function/func
WORKDIR /function
ENTRYPOINT ["/function/func"]
