# The server's image: the smm program and nothing else, as a user that isn't root. Claude Code is
# installed when a pod starts, by smm install-claude, as Anthropic's licence doesn't let us include it. Release archives
# come from GoReleaser instead (.goreleaser.yaml).
FROM --platform=$BUILDPLATFORM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /out/smm ./cmd/smm

# base rather than static: the investigator and assessor run Claude Code, which needs the C library
FROM gcr.io/distroless/base-debian13:nonroot@sha256:90ec1ffea069bc956aefca8e868eaf22db7126950e25fc63913c07a5c518ec75
COPY --from=build /out/smm /usr/local/bin/smm
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/smm"]
CMD ["server", "--data", "/data"]
