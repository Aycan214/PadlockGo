FROM debian:trixie-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends nmap ca-certificates >/dev/null
ENTRYPOINT ["nmap"]
