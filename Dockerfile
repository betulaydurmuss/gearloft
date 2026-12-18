FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/gearloft ./cmd/gearloft

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/gearloft /usr/local/bin/gearloft
USER nonroot:nonroot
EXPOSE 8769
ENTRYPOINT ["/usr/local/bin/gearloft"]
CMD ["serve", "-demo", "-addr", "0.0.0.0:8769", "-listen-any"]
