FROM debian:trixie-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends bash openssl dnsutils procps bsdextrautils ca-certificates git curl >/dev/null \
 && git clone -q --depth 1 -b v3.2.5 https://github.com/testssl/testssl.sh.git /testssl
ENTRYPOINT ["/testssl/testssl.sh"]
