FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 \
      python3-pip \
      krb5-user \
      dnsutils \
      netcat-openbsd \
      hashcat \
      pocl-opencl-icd \
      ocl-icd-libopencl1 \
      tcpdump \
      procps \
      ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# pocl gives hashcat a CPU OpenCL device; no GPU passthrough needed.
RUN pip3 install --no-cache-dir --break-system-packages impacket

COPY roast.sh /usr/local/bin/roast.sh
COPY ccache_to_hashcat.py /usr/local/bin/ccache_to_hashcat.py
COPY krb5.conf /work/krb5.conf
RUN chmod 0755 /usr/local/bin/roast.sh /usr/local/bin/ccache_to_hashcat.py

WORKDIR /work

ENTRYPOINT ["/usr/local/bin/roast.sh"]
CMD ["all"]
