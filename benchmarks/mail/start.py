"""Set E: real server software that starts in plain text (STARTTLS), one good
and one faulty server each. Every server has its own address and the usual port."""
import datetime, glob, json, os, pathlib, pwd, re, shutil, subprocess, time

D = pathlib.Path("/srv/pki"); D.mkdir(exist_ok=True)
NOW = datetime.datetime.now(datetime.timezone.utc)
ZONE = "mail.example"
HOSTS = []  # name, address, port, protocol, intended faults


def run(*a, ok=False, **k):
    r = subprocess.run([str(x) for x in a], capture_output=True, text=True, **k)
    if r.returncode and not ok:
        raise SystemExit(f"{a}\n{r.stdout}{r.stderr}")
    return r.stdout


def spawn(*a, **k):
    subprocess.Popen([str(x) for x in a], stdout=open(f"/tmp/{pathlib.Path(str(a[0])).name}.log", "a"), stderr=subprocess.STDOUT, **k)


day = lambda n: (NOW + datetime.timedelta(days=n)).strftime("%Y%m%d%H%M%SZ")


def cert(name, subject, ext, start, end, by=None, bits=2048):
    k, c = D / f"{name}.key", D / f"{name}.crt"
    run("openssl", "genpkey", "-quiet", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{bits}", "-out", k)
    (D / f"{name}.cnf").write_text("[e]\n" + ext)
    run("openssl", "req", "-new", "-key", k, "-subj", subject, "-out", D / f"{name}.csr")
    sign = ["-CA", D / f"{by}.crt", "-CAkey", D / f"{by}.key"] if by else ["-signkey", k]
    run("openssl", "x509", "-req", "-in", D / f"{name}.csr", *sign, "-sha256", "-not_before", day(start), "-not_after", day(end), "-extfile", D / f"{name}.cnf", "-extensions", "e", "-out", c)


CA = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
cert("root", "/CN=Mail Bench Root", CA, -900, 3000, bits=3072)
cert("inter", "/CN=Mail Bench CA", CA, -850, 1500, "root", 3072)
cert("stranger", "/CN=Stranger Root", CA, -850, 1500, bits=3072)


def server(name, proto, port, faults=(), start=-10, end=80, names=None, by="inter"):
    host, ip = f"{name}.{ZONE}", f"10.78.0.{len(HOSTS) + 1}"
    run("ip", "addr", "add", ip + "/32", "dev", "lo")
    cert(name, f"/CN={(names or [host])[0]}", "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=" + ",".join("DNS:" + n for n in names or [host]) + "\n", start, end, by)
    pem = D / f"{name}.pem"
    pem.write_text((D / f"{name}.crt").read_text() + ("" if by is None else (D / f"{by}.crt").read_text()))
    HOSTS.append(dict(host=host, ip=ip, port=port, proto=proto, faults=sorted(faults)))
    return ip, pem, D / f"{name}.key"


GOOD = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384"
os.chmod("/srv/pki", 0o755)


def readable(*files):
    for f in files:
        os.chmod(f, 0o644)


# --- Postfix: one master, one line per server
smtp = []
pathlib.Path("/etc/postfix/main.cf").write_text("compatibility_level=3.6\nmyhostname=mx.mail.example\nmydestination=\nmaillog_file=/var/log/postfix.log\ninet_protocols=ipv4\nsmtpd_tls_mandatory_protocols=>=TLSv1.2\nsmtpd_tls_protocols=>=TLSv1.2\nsmtpd_client_connection_rate_limit=0\nmaillog_file_permissions=0644\nqueue_directory=/var/spool/postfix\n")


def postfix(name, faults=(), port=25, opts=(), level="may", **k):
    ip, pem, key = server(name, "smtp", port, faults, **k)
    both = D / f"{name}.both"; both.write_text(key.read_text() + pem.read_text())
    smtp.append(f"{ip}:{port} inet n - n - - smtpd\n  -o smtpd_tls_chain_files={both}\n  -o smtpd_tls_security_level={level}\n" + "".join(f"  -o {{{o}}}\n" for o in opts or ["smtpd_tls_exclude_ciphers = aNULL, kRSA"]))


postfix("smtp-good")
postfix("smtp-expired", ["expired"], start=-120, end=-30)
postfix("smtp-anonymous", ["anon"], opts=["smtpd_tls_exclude_ciphers = kRSA"])  # Postfix's own default
postfix("smtp-old", ["tls10", "tls11"], opts=["smtpd_tls_protocols = >=TLSv1", "tls_medium_cipherlist = ALL:!aNULL:!RSA:!DHE:@SECLEVEL=0"])
postfix("smtp-no-tls", ["no_starttls"], level="none")
m = pathlib.Path("/etc/postfix/master.cf")
m.write_text("\n".join(l for l in pathlib.Path("/usr/share/postfix/master.cf.dist").read_text().splitlines() if not re.match(r"(smtp\s+inet|#|\s*$)", l)) + "\n" + "".join(smtp))
run("postfix", "start", ok=True)


# --- Dovecot: IMAP, POP3 and ManageSieve, one instance per server
def dovecot(name, proto, port, faults=(), low="TLSv1.2", ciphers=GOOD, **k):
    ip, pem, key = server(name, proto, port, faults, **k)
    base = pathlib.Path(f"/srv/dovecot-{name}"); base.mkdir()
    login = {"imap": "imap", "pop3": "pop3", "sieve": "managesieve"}[proto]
    (base / "c.conf").write_text(f"""dovecot_config_version = 2.4.0
dovecot_storage_version = 2.4.0
base_dir = {base}/run
log_path = {base}/log
protocols = {proto}
listen = {ip}
ssl = yes
ssl_server_cert_file = {pem}
ssl_server_key_file = {key}
ssl_min_protocol = {low}
ssl_cipher_list = {ciphers}
service {login}-login {{
  inet_listener {"sieve" if proto == "sieve" else proto} {{
    port = {port}
  }}
  inet_listener {proto}s {{
    port = 0
  }}
  service_restart_request_count = 1
}}
passdb static {{
  password = x
}}
""")
    spawn("dovecot", "-F", "-c", base / "c.conf")


dovecot("imap-good", "imap", 143)
dovecot("imap-wrong-name", "imap", 143, ["wrong_host"], names=["old.mail.example"])
dovecot("pop3-good", "pop3", 110)
dovecot("pop3-static-rsa", "pop3", 110, ["static_rsa"], ciphers=GOOD + ":AES128-GCM-SHA256")
dovecot("sieve-good", "sieve", 4190)
dovecot("sieve-self-signed", "sieve", 4190, ["self_signed"], by=None)


# --- vsftpd
def vsftpd(name, faults=(), **k):
    ip, pem, key = server(name, "ftp", 21, faults, **k)
    c = pathlib.Path(f"/srv/{name}.conf")
    c.write_text(f"listen=YES\nlisten_ipv6=NO\nlisten_address={ip}\nssl_enable=YES\nrsa_cert_file={pem}\nrsa_private_key_file={key}\nssl_tlsv1=NO\nssl_sslv2=NO\nssl_sslv3=NO\nssl_ciphers={GOOD}\nseccomp_sandbox=NO\nbackground=NO\nsecure_chroot_dir=/var/run/vsftpd/empty\n")
    spawn("vsftpd", c)


os.makedirs("/var/run/vsftpd/empty", exist_ok=True)
vsftpd("ftp-good")
vsftpd("ftp-unknown-ca", ["not_trusted"], by="stranger")


# --- PostgreSQL
def owned(user, *files):
    p = pwd.getpwnam(user)
    out = []
    for f in files:
        g = pathlib.Path(f"/srv/{user}-{f.name}"); shutil.copy(f, g); os.chown(g, p.pw_uid, p.pw_gid); os.chmod(g, 0o600); out.append(g)
    return out


def postgres(name, faults=(), low="TLSv1.2", ciphers=GOOD, **k):
    ip, pem, key = server(name, "postgres", 5432, faults, **k)
    pem, key = owned("postgres", pem, key)
    b = glob.glob("/usr/lib/postgresql/*/bin")[0]
    data = f"/var/lib/postgresql/{name}"
    run("su", "postgres", "-c", f"{b}/initdb -D {data} -A reject")
    spawn("su", "postgres", "-c", f"{b}/postgres -D {data} -c listen_addresses={ip} -c unix_socket_directories= -c ssl=on -c ssl_cert_file={pem} -c ssl_key_file={key} -c ssl_min_protocol_version={low} -c ssl_ciphers={ciphers} -c shared_buffers=16MB")


postgres("postgres-good")
postgres("postgres-three-days", ["renew_now"], start=-87, end=3.4)


# --- MariaDB
def mariadb(name, faults=(), versions="TLSv1.2,TLSv1.3", **k):
    ip, pem, key = server(name, "mysql", 3306, faults, **k)
    pem, key = owned("mysql", pem, key)
    data = f"/var/lib/mysql-{name}"
    run("mariadb-install-db", "--user=mysql", f"--datadir={data}", "--skip-test-db")
    # Without an account for other hosts the server turns every client away before TLS.
    init = pathlib.Path(f"/srv/{name}.sql"); init.write_text("CREATE USER IF NOT EXISTS 'app'@'%' IDENTIFIED BY 'x' ACCOUNT LOCK;\n"); os.chmod(init, 0o644)
    spawn("mariadbd", "--no-defaults", f"--init-file={init}", "--user=mysql", f"--datadir={data}", f"--bind-address={ip}", f"--socket=/tmp/{name}.sock", f"--pid-file=/tmp/{name}.pid", f"--ssl-cert={pem}", f"--ssl-key={key}", f"--tls-version={versions}", f"--ssl-cipher={GOOD}", "--innodb-buffer-pool-size=16M")


mariadb("mysql-good")
mariadb("mysql-expired", ["expired"], start=-400, end=-3)


# --- OpenLDAP
def slapd(name, faults=(), low="3.3", **k):
    ip, pem, key = server(name, "ldap", 389, faults, **k)
    pem, key = owned("openldap", pem, key)
    data = pathlib.Path(f"/srv/{name}"); data.mkdir(); shutil.chown(data, "openldap", "openldap")
    c = pathlib.Path(f"/srv/{name}.conf")
    c.write_text(f"include /etc/ldap/schema/core.schema\nmodulepath /usr/lib/ldap\nmoduleload back_mdb\npidfile {data}/pid\nTLSCertificateFile {pem}\nTLSCertificateKeyFile {key}\nTLSProtocolMin {low}\nTLSCipherSuite {GOOD}\ndatabase mdb\nsuffix dc=mail,dc=example\ndirectory {data}\n")
    spawn("slapd", "-f", c, "-h", f"ldap://{ip}/", "-u", "openldap", "-g", "openldap", "-d", "0")


slapd("ldap-good")
slapd("ldap-no-chain", ["not_trusted"], by="stranger")


# --- Prosody (clients and servers)
def prosody(name, proto, port, faults=(), protocol="tlsv1_2+", **k):
    ip, pem, key = server(name, proto, port, faults, **k)
    pem, key = owned("prosody", pem, key)
    base = pathlib.Path(f"/srv/{name}"); base.mkdir(); shutil.chown(base, "prosody", "prosody")
    vhost = f"{name}.{ZONE}"
    other = "s2s" if proto == "xmpp" else "c2s"
    (base / "c.lua").write_text(f"""run_as_root = false
daemonize = false
pidfile = "{base}/pid"
data_path = "{base}"
modules_enabled = {{ "tls"; "saslauth"; "dialback" }}
modules_disabled = {{ "{other}" }}
interfaces = {{ "{ip}" }}
c2s_require_encryption = true
s2s_require_encryption = true
ssl = {{ certificate = "{pem}"; key = "{key}"; protocol = "{protocol}"; ciphers = "{GOOD}" }}
log = {{ info = "{base}/log" }}
VirtualHost "{vhost}"
""")
    spawn("su", "prosody", "-s", "/bin/sh", "-c", f"prosody --config {base}/c.lua")


prosody("xmpp-good", "xmpp", 5222)
prosody("xmpp-wrong-name", "xmpp", 5222, ["wrong_host"], names=["chat.other.example"])
prosody("xmpp-server-good", "xmpp-server", 5269)


# --- xrdp
def xrdp(name, faults=(), **k):
    ip, pem, key = server(name, "rdp", 3389, faults, **k)
    pem, key = owned("xrdp", pem, key)
    c = pathlib.Path(f"/srv/{name}.ini")
    s = pathlib.Path("/etc/xrdp/xrdp.ini").read_text()
    for a, b in (("port", f"tcp://{ip}:3389"), ("security_layer", "tls"), ("certificate", pem), ("key_file", key), ("ssl_protocols", "TLSv1.2, TLSv1.3"), ("fork", "true"), ("LogFile", f"/tmp/{name}.log")):
        s = re.sub(rf"(?m)^{a}=.*$", f"{a}={b}", s, count=1)
    c.write_text(s)
    os.makedirs("/run/xrdp", exist_ok=True)
    spawn("xrdp", "--nodaemon", "--config", c, start_new_session=True)
    time.sleep(1)
    for p in ("/run/xrdp/xrdp.pid", "/var/run/xrdp.pid"):  # two instances
        pathlib.Path(p).unlink(missing_ok=True)


xrdp("rdp-good")
xrdp("rdp-expired", ["expired"], start=-200, end=-1)

with open("/etc/hosts", "a") as f:
    f.write("".join(f"{h['ip']} {h['host']}\n" for h in HOSTS))
pathlib.Path("/srv/ca.pem").write_text((D / "root.crt").read_text())
pathlib.Path("/srv/hosts.json").write_text(json.dumps(HOSTS))
import socket
for h in HOSTS:
    for i in range(60):
        try:
            socket.create_connection((h["ip"], h["port"]), 2).close(); break
        except OSError:
            time.sleep(0.5)
    else:
        print("DOWN", h["host"], flush=True)
time.sleep(2)
print("ready", flush=True)
while True:
    time.sleep(3600)
