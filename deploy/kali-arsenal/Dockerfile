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
    && rm -rf /var/lib/apt/lists/*

# Dedicated venv for custom Python OSINT/security tools built by AI agents
RUN python3 -m venv /opt/arsenal-venv \
    && /opt/arsenal-venv/bin/pip install --no-cache-dir --upgrade pip httpx holehe

ENV PATH="/opt/arsenal-venv/bin:/opt/custom-tools/bin:${PATH}"

WORKDIR /opt/custom-tools
RUN mkdir -p /opt/custom-tools/bin /opt/custom-tools/scripts /opt/custom-tools/wordlists

# Keep container alive for `docker exec kali-arsenal ...` by Flowsint or any AI engine
CMD ["sleep", "infinity"]
