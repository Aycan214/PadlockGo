set -e
python3 gen.py
grep -q sha256.badssl.example /etc/hosts || cat hosts >> /etc/hosts
awk '{print $1}' hosts | sort -u | while read -r ip; do ip addr add "$ip/32" dev lo; done
cat /srv/pki/root.crt /var/www/badssl/certs/sets/current/gen/crt/ca-root.crt $(ls /srv/pki/root1.crt 2>/dev/null) > /srv/ca.pem
nginx -c /srv/new.conf
/opt/nginx-old/sbin/nginx -c /srv/old.conf
/opt/nginx-old/sbin/nginx -c /srv/badssl.conf || echo "badssl failed"
echo ready
exec sleep infinity
