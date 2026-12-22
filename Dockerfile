FROM golang:alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN mkdir -p /out /data && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/myphr . && \
    chown 65532:65532 /data

FROM scratch
COPY --from=build /out/myphr /myphr
COPY --from=build --chown=65532:65532 /data /data
VOLUME ["/data"]
ENV ADDR=:8080 DATA_DIR=/data
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/myphr"]
