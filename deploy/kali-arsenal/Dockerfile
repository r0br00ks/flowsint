# Shared Kali Arsenal Container for Flowsint & All AI Engines (Dockerfarm)
# Reproducible source of truth in Git; built image + /opt/custom-tools backed up 3-2-1 (Git + GDrive + Bunny).
FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    wget \
    git \
    jq \
    python3 \
    python3-pip \
    python3-venv \
    dnsutils \
    whois \
    nmap \
    whatweb \
    wafw00f \
    sslscan \
    ffuf \
    gobuster \
    nikto \
    sqlmap \
    dnsrecon \
    exploitdb \
    nuclei \
    dnstwist \
    zstd \
    unzip \
    libpcap0.8t64 \
    && rm -rf /var/lib/apt/lists/*

# Pinned, checksum-verified ProjectDiscovery binaries for the zero-LLM Recon Runner.
# Install PD httpx as /usr/local/bin/pd-httpx (and /usr/local/bin/httpx without
# conflicting with /opt/arsenal-venv/bin/httpx, which precedes /usr/local/bin in PATH).
RUN set -eux; cd /tmp; \
    for spec in subfinder:2.17.0 dnsx:1.3.1 httpx:1.12.0 naabu:2.7.0; do \
      n="${spec%%:*}"; v="${spec##*:}"; z="${n}_${v}_linux_amd64.zip"; \
      base="https://github.com/projectdiscovery/$n/releases/download/v$v"; \
      curl -fsSL -o "$z" "$base/$z"; \
      case "$n" in naabu) sum="naabu-checksums.txt";; *) sum="${n}_${v}_checksums.txt";; esac; \
      curl -fsSL -o "$n.sum" "$base/$sum"; \
      grep " $z\$" "$n.sum" | sha256sum -c -; \
      unzip -o "$z" "$n" -d /usr/local/bin; \
      chmod 755 "/usr/local/bin/$n"; \
      if [ "$n" = "httpx" ]; then \
        cp -p /usr/local/bin/httpx /usr/local/bin/pd-httpx; \
      fi; \
      rm -f "$z" "$n.sum"; \
    done

# Dedicated venv for custom Python OSINT/security tools built by AI agents
RUN python3 -m venv /opt/arsenal-venv \
    && /opt/arsenal-venv/bin/pip install --no-cache-dir --upgrade pip httpx holehe

ENV PATH="/opt/arsenal-venv/bin:/opt/custom-tools/bin:${PATH}"

WORKDIR /opt/custom-tools
RUN mkdir -p /opt/custom-tools/bin /opt/custom-tools/scripts /opt/custom-tools/wordlists /opt/arsenal
COPY bridge.py /opt/arsenal/bridge.py

EXPOSE 8499
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD curl -fsS http://127.0.0.1:8499/health || exit 1

# Run the guardrailed HTTP bridge (also keeps container alive for docker exec)
CMD ["/opt/arsenal-venv/bin/python", "/opt/arsenal/bridge.py"]
