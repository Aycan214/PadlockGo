FROM debian:trixie-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends curl ca-certificates libssl3t64 >/dev/null \
 && cd /tmp && curl -fsSLO https://github.com/jbovet/tlschecker/releases/download/v3.2.1/tlschecker-linux-x86_64.tar.gz \
 && curl -fsSLO https://github.com/jbovet/tlschecker/releases/download/v3.2.1/tlschecker-linux-x86_64.tar.gz.sha256 \
 && sha256sum tlschecker-linux-x86_64.tar.gz && cat *.sha256 && tar xzf tlschecker-linux-x86_64.tar.gz && install "$(find . -name tlschecker -type f | head -1)" /usr/local/bin/
ENTRYPOINT ["tlschecker"]
