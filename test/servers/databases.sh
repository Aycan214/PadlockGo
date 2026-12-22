#!/bin/sh
# Real MariaDB and MySQL servers that count connections without a login, for
# TestDatabaseCounters in internal/probe.
#
#   sh test/servers/databases.sh up && PADLOCKGO_DATABASES=1 go test ./internal/probe -run Databases
#   sh test/servers/databases.sh down
set -e
case "$1" in
up)
	# The official images switch the counter off; these options and the mount
	# are what a normal installation has.
	run() { docker run -d --name "$1" --label padlockgo=test --cpus 1 -p "127.0.0.1:$2:3306" -e MYSQL_ROOT_PASSWORD=padlockgo -e MARIADB_ROOT_PASSWORD=padlockgo "$3" sh -c "$4" >/dev/null; }
	counted='--host-cache-size=128 --max-connect-errors=100 --performance-schema=ON'
	run padlockgo-db-mariadb 6001 mariadb:11.4 "exec docker-entrypoint.sh mariadbd --skip-name-resolve=0 $counted"
	run padlockgo-db-mysql84 6002 mysql:8.4 "sed -i '/^skip-/d' /etc/my.cnf; exec docker-entrypoint.sh mysqld $counted"
	run padlockgo-db-mysql57 6003 mysql:5.7 "sed -i '/^skip-/d' /etc/my.cnf; exec docker-entrypoint.sh mysqld $counted"
	for c in mariadb mysql84 mysql57; do
		until [ "$(docker logs padlockgo-db-$c 2>&1 | grep -c 'ready for connections.*\|port: 3306 ')" -ge 2 ] && docker logs padlockgo-db-$c 2>&1 | grep -q 'port: 3306 '; do sleep 1; done
	done
	;;
down)
	docker rm -f padlockgo-db-mariadb padlockgo-db-mysql84 padlockgo-db-mysql57
	;;
*)
	echo "usage: $0 up|down" >&2
	exit 2
	;;
esac
