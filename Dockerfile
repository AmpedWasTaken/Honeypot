FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/honeypot .

FROM alpine:3.24
RUN addgroup -S -g 10001 sensor && adduser -S -D -H -u 10001 -G sensor sensor \
    && mkdir -p /app/logs /app/data && chown -R 10001:10001 /app
WORKDIR /app
COPY --from=build /out/honeypot /usr/local/bin/honeypot
COPY config.container.yaml /app/config.yaml
USER 10001:10001
EXPOSE 2222 2121 30000-30100
ENTRYPOINT ["/usr/local/bin/honeypot", "-config", "/app/config.yaml"]
