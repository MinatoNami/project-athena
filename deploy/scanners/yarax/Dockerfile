FROM rust:1.91-alpine AS build
RUN apk add --no-cache musl-dev
ARG YARA_X_VERSION=1.25.0
RUN cargo install --locked --root /out --version "${YARA_X_VERSION}" yara-x-cli

FROM scratch
COPY --from=build /out/bin/yr /usr/local/bin/yr
USER 10001:10001
