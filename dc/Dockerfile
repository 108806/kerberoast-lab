FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
      samba \
      samba-ad-dc \
      samba-ad-provision \
      krb5-user \
      dnsutils \
      netcat-openbsd \
      acl \
      attr \
      ldb-tools \
      python3-setproctitle \
      procps \
      iproute2 \
      tcpdump \
      ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY provision.sh /usr/local/bin/provision.sh
RUN chmod 0755 /usr/local/bin/provision.sh

EXPOSE 53 88 135 139 389 445 464 636 3268

ENTRYPOINT ["/usr/local/bin/provision.sh"]
