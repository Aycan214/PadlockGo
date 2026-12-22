FROM debian:trixie-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends git gcc make perl libc6-dev ca-certificates zlib1g-dev >/dev/null \
 && git clone -q --depth 1 -b 2.2.5 https://github.com/rbsec/sslscan.git /s && cd /s && make -j4 static >/tmp/m.log 2>&1 || (tail -30 /tmp/m.log; false)
RUN cp /s/sslscan /usr/local/bin/
ENTRYPOINT ["sslscan"]
