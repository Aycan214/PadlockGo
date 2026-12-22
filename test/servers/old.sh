# One OpenSSL 1.0.2 server per weakness, each on its own port.
set -e
conf=/srv/o.cnf
printf '[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=old.test\n[v3]\nsubjectAltName=DNS:old.test,DNS:localhost\n' > $conf
openssl req -config $conf -x509 -newkey rsa:2048 -nodes -keyout rsa.key -out rsa.pem -days 90 -sha256 2>/dev/null
openssl req -config $conf -x509 -newkey rsa:1024 -nodes -keyout small.key -out small.pem -days 90 -sha1 2>/dev/null
openssl dhparam -dsaparam -out dh1024.pem 1024 2>/dev/null
openssl dhparam -dsaparam -out dh2048.pem 2048 2>/dev/null
serve() { port=$1; shift; openssl s_server -accept "$port" -www -quiet "$@" >/dev/null 2>&1 & }
serve 4001 -cert rsa.pem -key rsa.key -cipher 'ALL:COMPLEMENTOFALL' -dhparam dh1024.pem   # everything
serve 4002 -cert rsa.pem -key rsa.key -ssl3 -cipher 'ALL'                                 # SSL 3.0 only
serve 4003 -cert rsa.pem -key rsa.key -tls1 -cipher 'AES128-SHA:DES-CBC3-SHA'              # TLS 1.0, static RSA only
serve 4004 -cert rsa.pem -key rsa.key -no_ssl3 -no_tls1 -no_tls1_1 -cipher 'DHE-RSA-AES128-GCM-SHA256' -dhparam dh2048.pem
serve 4005 -cert small.pem -key small.key -no_ssl3 -cipher 'HIGH:!aNULL'                   # RSA-1024, SHA-1
serve 4006 -cert rsa.pem -key rsa.key -no_ssl3 -no_tls1 -no_tls1_1 -cipher 'EXP' -dhparam dh1024.pem
openssl req -x509 -newkey rsa:2048 -nodes -keyout first.key -out first.pem -days 90 -sha256 -subj /CN=first-site.test 2>/dev/null
serve 4007 -cert rsa.pem -key rsa.key -ssl2 -cipher 'ALL'                                 # SSL 2.0 only
serve 4008 -cert first.pem -key first.key -servername old.test -cert2 rsa.pem -key2 rsa.key -cipher 'ALL' # another site without SNI
echo ready
wait
