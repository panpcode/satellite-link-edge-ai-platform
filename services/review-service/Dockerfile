FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
COPY ui ./ui
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /review-service .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /review-service /review-service
EXPOSE 8090 9104
ENTRYPOINT ["/review-service"]
