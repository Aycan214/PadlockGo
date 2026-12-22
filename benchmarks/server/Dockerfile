# All test servers in one container: nginx with OpenSSL 1.0.2u for what is
# switched off today, and Debian's nginx with OpenSSL 3.5 for the rest.
FROM debian:trixie-slim AS old
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends gcc make perl libc6-dev curl ca-certificates zlib1g-dev libpcre2-dev patch >/dev/null
RUN curl -fsSL -o /tmp/o.tgz https://github.com/openssl/openssl/releases/download/OpenSSL_1_0_2u/openssl-1.0.2u.tar.gz \
 && echo "ecd0c6ffb493dd06707d38b14bb4d8c2288bb7033735606569d8f90f89669d16  /tmp/o.tgz" | sha256sum -c \
 && mkdir /ssl /ngx && tar xzf /tmp/o.tgz -C /ssl --strip-components=1 \
 && curl -fsSL https://nginx.org/download/nginx-1.24.0.tar.gz | tar xz -C /ngx --strip-components=1
WORKDIR /ngx
RUN ./configure --prefix=/opt/nginx-old --with-http_ssl_module --with-cc-opt="-Wno-error" --with-openssl=/ssl \
      --with-openssl-opt="enable-ssl2 enable-ssl3 enable-ssl3-method enable-weak-ssl-ciphers zlib -Wno-error -fcommon -std=gnu99" >/dev/null \
 && make -j4 >/tmp/make.log 2>&1 || (tail -40 /tmp/make.log; false)
RUN make install >/dev/null && cp /ssl/.openssl/bin/openssl /opt/nginx-old/openssl

# badssl.com as its own Makefile builds it. "Expired" there means a certificate
# for one day, so the certificates are made three days in the past.
FROM ubuntu:24.04 AS badssl
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends jekyll make openssl git ca-certificates faketime >/dev/null
RUN git clone -q https://github.com/chromium/badssl.com.git /badssl.com && cd /badssl.com && git checkout -q bfc80f7c2bf0873e2fdc9ba79f38a5afd93570fb
WORKDIR /badssl.com
RUN export DOMAIN=badssl.example; past="$(date -d '3 days ago' '+%Y-%m-%d %H:%M:%S')"; \
    (cd certs && faketime "$past" make test O=sets/test D=badssl.example && cp -R sets/test sets/current) >/tmp/certs.log 2>&1 || (tail -40 /tmp/certs.log; false)
RUN cp certs/sets/current/gen/crt/ca-root.crt certs/sets/current/gen/crt/ca-untrusted-root.crt common/certs/ && DOMAIN=badssl.example jekyll build >/tmp/j.log 2>&1 || (tail -40 /tmp/j.log; false)

FROM debian:trixie-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends nginx-light openssl python3 curl iproute2 ca-certificates >/dev/null
# Safe primes, as openssl makes them by default.
RUN mkdir -p /srv && for b in 512 1024 2048; do openssl dhparam -out /srv/dh$b.pem $b 2>/dev/null; done
RUN openssl dhparam -out /srv/dh1536.pem 1536 2>/dev/null
COPY --from=old /opt/nginx-old /opt/nginx-old
COPY --from=badssl /badssl.com /var/www/badssl
COPY cases.py cases_d.py cases_f.py cases_g.py gen.py truth.py entry.sh /srv/

RUN mkdir -p /etc/keys && cp /var/www/badssl/certs/sets/current/gen/key/*.key /etc/keys/
WORKDIR /srv
CMD ["sh", "/srv/entry.sh"]
