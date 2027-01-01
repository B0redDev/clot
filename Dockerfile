FROM debian:bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates clang-19 curl git libc6-dev lld-19
ENV BLOOD_CC=clang-19 PATH=/root/.blood/bin:$PATH
WORKDIR /src
COPY package.blood package.lock LICENSE ./
RUN version=$(sed -n 's/.*toolchain: "\(.*\)".*/\1/p' package.blood) \
    && curl -fsSL --retry 5 "https://raw.githubusercontent.com/anomalyco/blood/v$version/tools/install/install.sh" -o /tmp/install.sh \
    && sh /tmp/install.sh --version "$version" \
    && mkdir /licenses && cp LICENSE /licenses/clot \
    && cp "/root/.blood/toolchains/v$version/LICENSE" /licenses/blood \
    && cp "/root/.blood/toolchains/v$version/THIRD-PARTY-NOTICES.md" "/root/.blood/toolchains/v$version/UNICODE-LICENSE.txt" /licenses/ \
    && blood pkg fetch
COPY src src
RUN blood build clot.main -o /clot

FROM scratch AS files
COPY --from=build /clot /clot
COPY --from=build /licenses /licenses

# glibc, and no shell
FROM gcr.io/distroless/base-nossl-debian12:nonroot
COPY --from=files /licenses /licenses
COPY --from=files /clot /usr/local/bin/clot
EXPOSE 8080 8443
ENTRYPOINT ["/usr/local/bin/clot"]
