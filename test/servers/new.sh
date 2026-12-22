# One OpenSSL 3.5 server per configuration, each on its own port.
set -e
san='subjectAltName=DNS:new.test,DNS:localhost'
openssl req -x509 -newkey rsa:2048 -nodes -keyout rsa.key -out rsa.pem -days 90 -subj /CN=new.test -addext "$san" 2>/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ec.key -out ec.pem -days 90 -subj /CN=new.test -addext "$san" 2>/dev/null
serve() { port=$1; shift; openssl s_server -accept "$port" -www -quiet "$@" >/dev/null 2>&1 & }
serve 5001 -cert ec.pem -key ec.key -dcert rsa.pem -dkey rsa.key                       # the defaults
serve 5002 -cert ec.pem -key ec.key -tls1_3                                            # TLS 1.3 only
serve 5003 -cert ec.pem -key ec.key -tls1_3 -groups X25519:secp256r1                   # no post-quantum group
serve 5004 -cert rsa.pem -key rsa.key -tls1_2 -cipher 'ECDHE-RSA-AES128-SHA'           # TLS 1.2, CBC only
serve 5005 -cert ec.pem -key ec.key -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384 -groups X25519MLKEM768
echo ready
wait
