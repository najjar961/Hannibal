# Hannibal wraith image — the recon/attack tools plus the egress-firewall
# entrypoint. Build it once:
#
#   docker build -t hannibal-wraith:latest -f docker/wraith.Dockerfile .
#
# then run a campaign with `hannibal run ... --execute --sandbox`. Each command
# runs in a throwaway container whose outbound traffic is locked to the scope
# (see docker/wraith-entrypoint.sh). The image is a starting point — pin
# versions or swap the base to suit your environment.
FROM debian:stable-slim

# apt tools: nmap, dig (dnsutils), whois, whatweb; iptables for the egress
# firewall; util-linux for setpriv (privilege drop); ca-certificates for TLS.
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap dnsutils whois whatweb \
        iptables util-linux ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

# ProjectDiscovery tools (httpx, nuclei, katana). The bootstrap Go below is only
# a starting point: GOTOOLCHAIN=auto lets `go install` fetch whatever newer
# toolchain each tool's go.mod requires (verified via the Go checksum database),
# so a tool release that bumps its Go version doesn't break the build.
ENV GOBIN=/usr/local/bin GOPATH=/go GOTOOLCHAIN=auto
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in amd64) goarch=amd64;; arm64) goarch=arm64;; *) goarch="$arch";; esac; \
    curl -fsSL "https://go.dev/dl/go1.23.4.linux-${goarch}.tar.gz" -o /tmp/go.tgz; \
    tar -C /usr/local -xzf /tmp/go.tgz; rm /tmp/go.tgz; \
    /usr/local/go/bin/go install github.com/projectdiscovery/httpx/cmd/httpx@latest; \
    /usr/local/go/bin/go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest; \
    /usr/local/go/bin/go install github.com/projectdiscovery/katana/cmd/katana@latest; \
    rm -rf /usr/local/go /go/pkg /go/src

# nuclei runs read-only at run time (-duc disables template update), so bake the
# templates in now. HOME=/tmp at run time keeps any cache on the writable tmpfs.
RUN nuclei -update-templates -duc >/dev/null 2>&1 || true

COPY docker/wraith-entrypoint.sh /usr/local/bin/wraith-entrypoint.sh
RUN chmod +x /usr/local/bin/wraith-entrypoint.sh

# The entrypoint installs the egress rules then drops to nobody and execs the
# tool argv passed as CMD (hannibal/sandbox.py appends [binary, *args]).
ENTRYPOINT ["/usr/local/bin/wraith-entrypoint.sh"]
