# CVE-2026-41940 lab: behavioural cPanel/WHM mock (vuln or patched by MODE).
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY mockwhm.go .
RUN CGO_ENABLED=0 go build -trimpath -o /mockwhm mockwhm.go

FROM alpine:3.20
RUN apk add --no-cache bash coreutils
COPY --from=build /mockwhm /mockwhm
EXPOSE 2087
ENTRYPOINT ["/mockwhm"]
