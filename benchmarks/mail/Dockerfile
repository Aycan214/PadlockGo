FROM debian:trixie-slim
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d && chmod +x /usr/sbin/policy-rc.d \
 && echo 'postfix postfix/main_mailer_type select No configuration' | debconf-set-selections \
 && echo 'slapd slapd/no_configuration boolean true' | debconf-set-selections \
 && apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    postfix dovecot-imapd dovecot-pop3d dovecot-managesieved vsftpd postgresql mariadb-server slapd prosody xrdp \
    openssl python3 iproute2 ca-certificates procps >/dev/null 2>&1
RUN mkdir -p /srv && openssl dhparam -out /srv/dh1024.pem 1024 2>/dev/null
COPY start.py truth.py /srv/
WORKDIR /srv
CMD ["python3", "-u", "/srv/start.py"]
