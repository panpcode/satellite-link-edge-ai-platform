FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /ground-ingester . && mkdir -p /data/objects

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /ground-ingester /ground-ingester
COPY --from=build --chown=nonroot:nonroot /data /data
WORKDIR /app
EXPOSE 8443 9102
ENTRYPOINT ["/ground-ingester"]
