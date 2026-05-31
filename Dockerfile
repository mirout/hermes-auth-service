FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/auth-service ./cmd/auth-service

FROM alpine:3.22
RUN addgroup -S app && adduser -S app -G app
WORKDIR /app
COPY --from=build /out/auth-service /usr/local/bin/auth-service
RUN mkdir -p /data && chown -R app:app /data
USER app
ENV LISTEN_ADDR=:8080 DB_PATH=/data/auth.sqlite3
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/auth-service"]
