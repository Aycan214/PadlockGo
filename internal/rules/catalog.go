// Package rules turns facts into findings. A rule never touches the network
// and gets the date as an input, so "what would happen on 15 March?" is the
// same code as "what is wrong today?".
package rules

import "github.com/Aycan214/padlockgo/internal/scanner"

const (
	critical = scanner.SeverityCritical
	high     = scanner.SeverityHigh
	medium   = scanner.SeverityMedium
	low      = scanner.SeverityLow
	info     = scanner.SeverityInfo
)

const (
	rfc5280 = "https://www.rfc-editor.org/rfc/rfc5280"
	rfc6797 = "https://www.rfc-editor.org/rfc/rfc6797"
	rfc8446 = "https://www.rfc-editor.org/rfc/rfc8446"
	rfc8659 = "https://www.rfc-editor.org/rfc/rfc8659"
	rfc9325 = "https://www.rfc-editor.org/rfc/rfc9325"
	brDoc   = "https://github.com/cabforum/servercert/blob/main/docs/BR.md"
	tlsref  = "https://data.tlsref.org/guidelines/6.0.json"
)

// Catalog lists every rule. Severity is the default; some rules raise or
// lower it by the situation and say so in the evidence.
var Catalog = []scanner.Rule{
	// Certificate
	{ID: "cert.expired", Category: scanner.CategoryCert, Severity: critical, Title: "The certificate has expired",
		Description: "Browsers show a full-page error and other programs refuse the connection.",
		Remediation: "Renew the certificate and reload the server. If renewal is automatic, find out why it did not run or why the server still uses the old file.",
		References:  []string{rfc5280 + "#section-4.1.2.5"}},
	{ID: "cert.not-yet-valid", Category: scanner.CategoryCert, Severity: critical, Title: "The certificate is not valid yet",
		Description: "Its first day lies in the future, so every client refuses it until then.",
		Remediation: "Use the previous certificate until that day, or have a new one issued. Check the clock of the machine that created it.",
		References:  []string{rfc5280 + "#section-4.1.2.5"}},
	{ID: "cert.name-mismatch", Category: scanner.CategoryCert, Severity: critical, Title: "The certificate is for another name",
		Description: "The host name is not in the certificate, so browsers warn that somebody may be pretending to be this site.",
		Remediation: "Issue a certificate that contains this name, or fix the virtual host that answers for it. If the name is no longer used, remove it from DNS.",
		References:  []string{"https://www.rfc-editor.org/rfc/rfc9525"}},
	{ID: "cert.self-signed", Category: scanner.CategoryCert, Severity: high, Title: "The certificate is self-signed",
		Description: "No authority vouches for it, so every client warns or refuses.",
		Remediation: "Get a free certificate through ACME (for example from Let's Encrypt). For an internal server, issue it from your own CA and pass that CA to PadlockGo with --ca-file.",
		References:  []string{rfc5280 + "#section-6"}},
	{ID: "cert.no-san", Category: scanner.CategoryCert, Severity: high, Title: "The certificate names no host",
		Description: "It has only a Common Name and no Subject Alternative Name. Browsers have ignored the Common Name since 2017.",
		Remediation: "Issue a new certificate with the host names as Subject Alternative Names.",
		References:  []string{"https://www.rfc-editor.org/rfc/rfc9525", "https://chromestatus.com/feature/4981025180483584"}},
	{ID: "cert.weak-key", Category: scanner.CategoryCert, Severity: high, Title: "A key in the chain is too short",
		Description: "Keys below RSA 2048 or ECDSA P-256 are not allowed in public certificates, and current clients refuse them.",
		Remediation: "Create a new key (ECDSA P-256 or P-384, or RSA 3072) and have the certificate reissued with it.",
		References:  []string{brDoc + "#615-key-sizes"}},
	{ID: "cert.weak-signature", Category: scanner.CategoryCert, Severity: high, Title: "The certificate is signed with SHA-1 or MD5",
		Description: "Signatures with these hashes can be forged, and browsers refuse them.",
		Remediation: "Have the certificate reissued; every public CA signs with SHA-256 or better. For an internal CA, change its signature algorithm.",
		References:  []string{brDoc + "#7132-signature-algorithmidentifier"}},
	{ID: "cert.lifetime-too-long", Category: scanner.CategoryCert, Severity: medium, Title: "The certificate is valid for longer than allowed",
		Description: "Public certificates may be valid for 398 days if issued before 15 March 2026, 200 days after that, 100 days from 15 March 2027 and 47 days from 15 March 2029. The CA must revoke one that exceeds the limit.",
		Remediation: "Ask the CA for a replacement before it revokes this one.",
		References:  []string{brDoc + "#632-certificate-operational-periods-and-key-pair-usage-periods"}},
	{ID: "cert.no-server-auth", Category: scanner.CategoryCert, Severity: high, Title: "The certificate is not meant for servers",
		Description: "Its extended key usage does not include server authentication, so clients refuse it for a website.",
		Remediation: "Request a TLS server certificate instead of, for example, a client or e-mail certificate.",
		References:  []string{rfc5280 + "#section-4.2.1.12"}},
	{ID: "cert.key-mismatch", Category: scanner.CategoryCert, Severity: critical, Title: "The private key does not belong to the certificate",
		Description: "The server will not start with this pair, or every handshake will fail.",
		Remediation: "Use the key that the certificate request was made with. If it is lost, create a new key and have the certificate reissued."},

	// Chain & browser trust
	{ID: "trust.untrusted", Category: scanner.CategoryTrust, Severity: high, Title: "No browser trusts the certificate",
		Description: "The chain does not end at a CA that Chrome, Firefox, Apple or Microsoft trust, or one of the CAs on the way was not allowed to issue this certificate.",
		Remediation: "Use a certificate from a public CA. If this is an internal server with its own CA, pass that CA to PadlockGo with --ca-file.",
		References:  []string{"https://www.ccadb.org/resources"}},
	{ID: "trust.browser-rejects", Category: scanner.CategoryTrust, Severity: critical, Title: "Some browsers reject the certificate",
		Description: "The root stores of the browser vendors differ. At least one of them does not accept this chain, so part of the visitors see an error.",
		Remediation: "Have the certificate reissued from a root that all four stores accept, or switch to a CA that has one.",
		References:  []string{"https://www.ccadb.org/resources", "https://googlechrome.github.io/chromerootprogram/"}},
	{ID: "trust.p256-ca", Category: scanner.CategoryTrust, Severity: high, Title: "Browsers will reject this chain on 15 March 2027",
		Description: "A CA certificate in the chain has an ECDSA P-256 key. Chrome, Edge, Firefox and Apple stop accepting public chains with such a CA, no matter when the certificate was issued. The server's own key may stay P-256; only the CAs above it matter.",
		Remediation: "Renew the certificate from a chain without a P-256 CA before that day. Most CAs already offer one; with ACME, force a renewal and check the new issuer. If a CDN manages the certificate, choose another issuer there.",
		References:  []string{"https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o", "https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/", "https://github.com/apple/apple-root-program/blob/main/policy.md"}},
	{ID: "trust.root-leaving", Category: scanner.CategoryTrust, Severity: low, Title: "A browser will not accept new certificates from this root",
		Description: "The current certificate keeps working, but one issued after the given date is only accepted if it leads to a newer root. CAs normally switch in time by themselves.",
		Remediation: "After the next renewal, check that the issuer has changed. If you pin the intermediate or configure the chain by hand, replace it then.",
		References:  []string{"https://googlechrome.github.io/chromerootprogram/"}},
	{ID: "trust.incomplete-chain", Category: scanner.CategoryTrust, Severity: high, Title: "The server does not send the intermediate certificate",
		Description: "Desktop browsers often find it by themselves, but curl, Java, Node.js, Python, Go and many phones fail with an \"unknown issuer\" error.",
		Remediation: "Configure the full chain: with certbot use fullchain.pem instead of cert.pem; with other CAs append the intermediate certificate to the file of the server certificate.",
		References:  []string{rfc8446 + "#section-4.4.2"}},
	{ID: "trust.expired-intermediate", Category: scanner.CategoryTrust, Severity: high, Title: "The server sends an expired intermediate certificate",
		Description: "Clients that build the chain from what the server sends fail, even though the certificate itself is still valid.",
		Remediation: "Replace the chain file with the current one of your CA.",
		References:  []string{rfc5280 + "#section-6.1.3"}},
	{ID: "trust.intermediate-expires-first", Category: scanner.CategoryTrust, Severity: medium, Title: "The intermediate expires before the certificate",
		Description: "The site stops working on that day although its own certificate looks valid, which is easy to miss in monitoring.",
		Remediation: "Renew the certificate before that day; the new one comes with a newer intermediate. Update the chain file at the same time.",
		References:  []string{rfc5280 + "#section-6.1.3"}},
	{ID: "trust.chain-order", Category: scanner.CategoryTrust, Severity: low, Title: "The certificates are sent in the wrong order",
		Description: "Each certificate should be followed by the one that signed it. Most clients sort them, some older ones fail.",
		Remediation: "Order the chain file: server certificate first, then its issuer, and so on, without the root.",
		References:  []string{"https://www.rfc-editor.org/rfc/rfc5246#section-7.4.2"}},
	{ID: "trust.extra-certificates", Category: scanner.CategoryTrust, Severity: info, Title: "The server sends certificates nobody needs",
		Description: "The root is already in every client, and unrelated certificates are ignored. They only make each handshake larger.",
		Remediation: "Leave only the server certificate and its intermediates in the chain file.",
		References:  []string{rfc8446 + "#section-4.4.2"}},
	{ID: "trust.revoked", Category: scanner.CategoryTrust, Severity: critical, Title: "The CA has revoked the certificate",
		Description: "It is on the CA's revocation list. Browsers refuse it as soon as they have the new list.",
		Remediation: "Replace the certificate now. If the reason is a leaked key, create a new key as well and find out how it leaked.",
		References:  []string{rfc5280 + "#section-5"}},
	{ID: "trust.ct", Category: scanner.CategoryTrust, Severity: high, Title: "The certificate lacks proof of public logging",
		Description: "Chrome and Apple only accept public certificates with enough signed timestamps (SCTs) from Certificate Transparency logs. Without them visitors see an error.",
		Remediation: "Have the certificate reissued; public CAs embed the timestamps by default. Make sure that no \"do not log\" option was chosen.",
		References:  []string{"https://googlechrome.github.io/CertificateTransparency/ct_policy.html", "https://github.com/apple/apple-root-program/blob/main/ct/ct-policy.md"}},

	// Renewal
	{ID: "renewal.expires-soon", Category: scanner.CategoryRenewal, Severity: medium, Title: "The certificate expires soon and was not renewed",
		Description: "Automatic renewal normally replaces a certificate when a third of its lifetime is left. This one is well past that point, so the automation is probably broken.",
		Remediation: "Renew it now, then check the renewal job: its log, its credentials, port 80 or the DNS record it needs, and whether the server is reloaded afterwards.",
		References:  []string{"https://letsencrypt.org/docs/integration-guide/#when-to-renew"}},
	{ID: "renewal.overdue", Category: scanner.CategoryRenewal, Severity: medium, Title: "The CA's renewal window has passed",
		Description: "The CA publishes when it wants each certificate to be renewed (ACME Renewal Information). That window is over and the server still uses this certificate.",
		Remediation: "Run the renewal and look at why it did not happen. Use an ACME client that supports ARI.",
		References:  []string{"https://www.rfc-editor.org/rfc/rfc9773"}},
	{ID: "renewal.ca-asks-replacement", Category: scanner.CategoryRenewal, Severity: high, Title: "The CA asks for this certificate to be replaced now",
		Description: "The CA moved the renewal window into the past, long before the normal time. CAs do that shortly before they revoke certificates.",
		Remediation: "Force a renewal today and reload the server.",
		References:  []string{"https://www.rfc-editor.org/rfc/rfc9773#section-4.2"}},
	{ID: "renewal.not-deployed", Category: scanner.CategoryRenewal, Severity: high, Title: "A renewed certificate exists, but the server still uses the old one",
		Description: "The public logs show a newer certificate for this name. The renewal worked; the new file did not reach this server or the server was not reloaded.",
		Remediation: "Copy the new certificate to this server and reload it. Add the reload to the renewal job, for example with certbot's --deploy-hook.",
		References:  []string{"https://www.rfc-editor.org/rfc/rfc6962"}},
	{ID: "renewal.caa-blocks", Category: scanner.CategoryRenewal, Severity: high, Title: "The CAA record forbids the CA that issued this certificate",
		Description: "The certificate works today, but the CA must refuse to renew it while the DNS record does not name it.",
		Remediation: "Add the CA to the CAA record of the domain, or renew with one that it already names.",
		References:  []string{rfc8659}},
	{ID: "renewal.lifetime-shrinks", Category: scanner.CategoryRenewal, Severity: info, Title: "The next certificate will be valid for a shorter time",
		Description: "Certificates issued from 15 March 2027 may last 100 days, from 15 March 2029 only 47 days. Renewing by hand no longer works then.",
		Remediation: "Automate the renewal with ACME before the next one is due.",
		References:  []string{brDoc + "#632-certificate-operational-periods-and-key-pair-usage-periods"}},

	// Protocol versions
	{ID: "protocol.sslv2", Category: scanner.CategoryProtocol, Severity: high, Title: "SSL 2.0 is still accepted",
		Description: "It has been broken since the 1990s. Even one server with SSL 2.0 lets an attacker decrypt TLS connections of every other server that uses the same RSA key (DROWN).",
		Remediation: "Switch SSL 2.0 off and update the TLS library: no current one still contains it. Then issue a new certificate with a new key.",
		References:  []string{"https://drownattack.com/", "https://www.rfc-editor.org/rfc/rfc6176"}},
	{ID: "protocol.sslv3", Category: scanner.CategoryProtocol, Severity: high, Title: "SSL 3.0 is still accepted",
		Description: "Its encryption can be broken (POODLE), and an attacker in the network can push old clients down to it.",
		Remediation: "Switch SSL 3.0 off and allow only TLS 1.2 and 1.3.",
		References:  []string{"https://www.rfc-editor.org/rfc/rfc7568"}},
	{ID: "protocol.legacy-tls", Category: scanner.CategoryProtocol, Severity: medium, Title: "TLS 1.0 or 1.1 is still accepted",
		Description: "Both have been formally retired since 2021, and no browser uses them. Security audits such as PCI DSS fail on them.",
		Remediation: "Allow only TLS 1.2 and 1.3, for example with ssl_protocols TLSv1.2 TLSv1.3; in nginx. If an old device still needs it, give that device its own host.",
		References:  []string{"https://www.rfc-editor.org/rfc/rfc8996"}},
	{ID: "protocol.legacy-only", Category: scanner.CategoryProtocol, Severity: critical, Title: "The server has no protocol that browsers accept",
		Description: "It offers neither TLS 1.2 nor TLS 1.3. Current browsers can't connect at all.",
		Remediation: "Update the TLS library or put a current reverse proxy in front of the server.",
		References:  []string{"https://www.rfc-editor.org/rfc/rfc8996"}},
	{ID: "protocol.no-starttls", Category: scanner.CategoryProtocol, Severity: high, Title: "The service has no encryption",
		Description: "The server speaks its protocol but offers no way to switch to TLS. Passwords and content can be read and changed on the way.",
		Remediation: "Give the service a certificate and switch STARTTLS on. If it is only used locally, close the port to the outside.",
		References:  []string{"https://datatracker.ietf.org/doc/html/rfc8314", "https://datatracker.ietf.org/doc/html/rfc3207"}},
	{ID: "protocol.no-tls13", Category: scanner.CategoryProtocol, Severity: low, Title: "TLS 1.3 is missing",
		Description: "TLS 1.3 connects faster, leaves no weak choices, and is required for encryption that withstands quantum computers.",
		Remediation: "Enable TLS 1.3; all current servers and TLS libraries have it.",
		References:  []string{rfc8446, tlsref}},
	{ID: "protocol.compression", Category: scanner.CategoryProtocol, Severity: medium, Title: "TLS compression is on",
		Description: "An attacker who can make the browser send requests can read cookies from the size of the answers (CRIME).",
		Remediation: "Switch TLS compression off, or update the TLS library: current ones no longer have it.",
		References:  []string{rfc9325 + "#section-3.3"}},
	{ID: "protocol.no-secure-renegotiation", Category: scanner.CategoryProtocol, Severity: medium, Title: "Secure renegotiation is missing",
		Description: "The server does not send the RFC 5746 information. An attacker may be able to insert data at the start of a session, and OpenSSL 3 clients refuse to connect.",
		Remediation: "Update the TLS library; every version since 2010 has the fix.",
		References:  []string{"https://www.rfc-editor.org/rfc/rfc5746"}},

	// Ciphers & key exchange
	{ID: "cipher.broken", Category: scanner.CategoryCipher, Severity: high, Title: "Broken ciphers are accepted",
		Description: "The server accepts ciphers without encryption or authentication, or ones that can be broken (EXPORT, DES, RC2, RC4). An attacker in the network may be able to read the traffic.",
		Remediation: "Remove them from the cipher list. The Mozilla/TLSRef \"intermediate\" list is a safe start.",
		References:  []string{"https://www.rfc-editor.org/rfc/rfc7465", rfc9325 + "#section-4.1", tlsref}},
	{ID: "cipher.legacy-only", Category: scanner.CategoryCipher, Severity: critical, Title: "The server has no cipher that browsers accept",
		Description: "Chrome, Edge and Firefox no longer have any of its ciphers, so visitors see only an error page. Command-line tools often still connect, which is why this goes unnoticed.",
		Remediation: "Enable the ECDHE suites with AES-GCM and ChaCha20-Poly1305, and TLS 1.3.",
		References:  []string{tlsref}},
	{ID: "cipher.3des", Category: scanner.CategoryCipher, Severity: medium, Title: "3DES is accepted",
		Description: "Its 64-bit blocks repeat in long connections, which can reveal parts of the content (Sweet32).",
		Remediation: "Remove the 3DES suites from the cipher list; no client that supports TLS 1.2 needs them.",
		References:  []string{"https://sweet32.info/", rfc9325 + "#section-4.1"}},
	{ID: "cipher.static-rsa", Category: scanner.CategoryCipher, Severity: low, Title: "Key exchange without forward secrecy is accepted",
		Description: "With a static key exchange, somebody who records traffic today can read all of it once the server's key leaks. The TLS standard no longer allows it.",
		Remediation: "Offer only ECDHE suites (and TLS 1.3).",
		References:  []string{"https://www.rfc-editor.org/rfc/rfc10015", tlsref}},
	{ID: "cipher.weak-dh", Category: scanner.CategoryCipher, Severity: high, Title: "The Diffie-Hellman group is too small",
		Description: "Groups up to 1024 bits can be broken in advance by a large organization (Logjam); 2048 bits is the minimum.",
		Remediation: "Switch the DHE suites off and use ECDHE. Creating a larger group is only the second-best fix.",
		References:  []string{"https://weakdh.org/", rfc9325 + "#section-4.1"}},
	{ID: "cipher.unsafe-dh", Category: scanner.CategoryCipher, Severity: low, Title: "The Diffie-Hellman group is not built safely",
		Description: "The key exchange is only as strong as the number behind it. It should be a prime p for which (p-1)/2 is prime too, as in the groups of RFC 7919; otherwise the group can contain small subgroups that weaken it.",
		Remediation: "Switch the DHE suites off and use ECDHE. If you need DHE, take the group ffdhe2048 of RFC 7919 instead of one from openssl dhparam -dsaparam.",
		References:  []string{"https://www.rfc-editor.org/rfc/rfc7919#appendix-A", rfc9325 + "#section-4.1"}},
	{ID: "cipher.dhe", Category: scanner.CategoryCipher, Severity: low, Title: "Finite-field Diffie-Hellman (DHE) is accepted",
		Description: "It is slow, clients can't check the group, and the TLS standard no longer allows it in TLS 1.2. Browsers don't use it.",
		Remediation: "Remove the DHE suites; ECDHE covers every client that supports TLS 1.2.",
		References:  []string{"https://www.rfc-editor.org/rfc/rfc10015", tlsref}},
	{ID: "cipher.no-aead", Category: scanner.CategoryCipher, Severity: medium, Title: "TLS 1.2 offers only old CBC ciphers",
		Description: "CBC suites have a history of padding attacks (Lucky 13). Modern suites (GCM, ChaCha20-Poly1305) don't, and are faster.",
		Remediation: "Enable the ECDHE suites with AES-GCM and ChaCha20-Poly1305.",
		References:  []string{rfc9325 + "#section-4.2"}},
	{ID: "cipher.no-post-quantum", Category: scanner.CategoryCipher, Severity: low, Title: "No post-quantum key exchange",
		Description: "Traffic recorded today could be decrypted by a future quantum computer. Current browsers already prefer X25519MLKEM768; this server does not offer it.",
		Remediation: "Update to a TLS library that has it on by default (OpenSSL 3.5, Go 1.24, BoringSSL) and don't restrict the groups, or add X25519MLKEM768 to the list.",
		References:  []string{"https://www.rfc-editor.org/rfc/rfc10024", tlsref}},
	{ID: "cipher.policy", Category: scanner.CategoryCipher, Severity: low, Title: "The configuration differs from the chosen policy",
		Description: "You asked for a comparison with the TLSRef 6.0 guideline (--policy). The server offers something that the guideline does not list, or lacks something that it requires.",
		Remediation: "Change the server's protocol, cipher and group lists to the ones of the guideline.",
		References:  []string{tlsref, "https://tlsref.org/"}},

	// HTTPS & HSTS
	{ID: "https.missing", Category: scanner.CategoryHTTPS, Severity: high, Title: "The site works only without encryption",
		Description: "Port 80 answers, port 443 does not. Everything visitors send can be read and changed on the way, and browsers show \"Not secure\".",
		Remediation: "Set up HTTPS with a free certificate and redirect port 80 to it.",
		References:  []string{"https://letsencrypt.org/getting-started/"}},
	{ID: "https.no-redirect", Category: scanner.CategoryHTTPS, Severity: medium, Title: "HTTP is not redirected to HTTPS",
		Description: "A visitor who types the address or follows an old link stays on an unencrypted page.",
		Remediation: "Answer every request on port 80 with a permanent redirect (301 or 308) to the same address with https://.",
		References:  []string{rfc6797 + "#section-7.2"}},
	{ID: "https.insecure-hop", Category: scanner.CategoryHTTPS, Severity: high, Title: "A redirect leads from HTTPS back to HTTP",
		Description: "The visitor starts on an encrypted page and is sent over an unencrypted one, where the answer can be changed.",
		Remediation: "Let every redirect point to an https:// address. Often the application builds its links without knowing that a proxy ends TLS in front of it: pass X-Forwarded-Proto.",
		References:  []string{rfc6797 + "#section-7.2"}},
	{ID: "https.redirect-other-host", Category: scanner.CategoryHTTPS, Severity: low, Title: "The redirect skips the host's own HSTS header",
		Description: "HTTP goes straight to another host. Browsers therefore never see the HSTS header that this host sends, and its name stays unprotected.",
		Remediation: "Redirect to https:// on the same host first and from there to the other one.",
		References:  []string{"https://hstspreload.org/#submission-requirements"}},
	{ID: "https.hsts-missing", Category: scanner.CategoryHTTPS, Severity: medium, Title: "The HSTS header is missing",
		Description: "Without Strict-Transport-Security an attacker in the same network can keep a visitor on HTTP before the redirect happens.",
		Remediation: "Send Strict-Transport-Security: max-age=63072000 on every HTTPS answer. Start with a short time (max-age=300) and raise it once everything works.",
		References:  []string{rfc6797, tlsref}},
	{ID: "https.hsts-short", Category: scanner.CategoryHTTPS, Severity: low, Title: "The HSTS time is short",
		Description: "The protection ends if the visitor doesn't come back within that time.",
		Remediation: "Raise max-age to at least half a year, better two years (63072000).",
		References:  []string{tlsref}},
	{ID: "https.hsts-invalid", Category: scanner.CategoryHTTPS, Severity: medium, Title: "The HSTS header is not valid, so browsers ignore it",
		Description: "The header is there, but it breaks the rules of RFC 6797. A browser then behaves as if it was missing.",
		Remediation: "Send exactly one header in the form Strict-Transport-Security: max-age=63072000; includeSubDomains.",
		References:  []string{rfc6797 + "#section-6.1"}},
	{ID: "https.hsts-twice", Category: scanner.CategoryHTTPS, Severity: low, Title: "The HSTS header is sent more than once",
		Description: "Browsers read only the first header. A change to the other one, for example in the application while the proxy sends its own, has no effect.",
		Remediation: "Send the header in one place only: in the proxy or in the application.",
		References:  []string{rfc6797 + "#section-8.1"}},
	{ID: "https.hsts-breaks-subdomain", Category: scanner.CategoryHTTPS, Severity: high, Title: "HSTS of the parent domain locks visitors out",
		Description: "The parent domain sends includeSubDomains, so browsers use only HTTPS for this host as well. It has no working HTTPS, and visitors get no way to continue.",
		Remediation: "Set up HTTPS on this host. Taking includeSubDomains back only helps after visitors have opened the parent domain again.",
		References:  []string{rfc6797 + "#section-8.3"}},
	{ID: "https.preload-not-eligible", Category: scanner.CategoryHTTPS, Severity: low, Title: "The HSTS header asks for preloading, but doesn't qualify",
		Description: "The preload directive only has an effect if the domain meets the requirements of the browsers' list. A domain that stops meeting them can be removed.",
		Remediation: "Either meet the requirements (max-age of a year, includeSubDomains, redirect on the same host) or remove the word preload. The list's operators no longer recommend preloading.",
		References:  []string{"https://hstspreload.org/"}},

	// DNS & issuance
	{ID: "dns.no-caa", Category: scanner.CategoryDNS, Severity: info, Title: "No CAA record",
		Description: "Any public CA may issue certificates for this domain. A CAA record limits that to the ones you use.",
		Remediation: "Add a record such as: example.com. CAA 0 issue \"letsencrypt.org\". Name every CA you use, including those of your CDN.",
		References:  []string{rfc8659}},
	{ID: "dns.caa-invalid", Category: scanner.CategoryDNS, Severity: medium, Title: "The CAA record can't be understood",
		Description: "A CA that meets a broken record or an unknown critical property must not issue, so the next renewal may fail.",
		Remediation: "Correct the record. Valid properties for websites are issue, issuewild and iodef.",
		References:  []string{rfc8659 + "#section-4.5"}},
	{ID: "dns.dangling-cname", Category: scanner.CategoryDNS, Severity: high, Title: "A DNS alias points to a name that no longer exists",
		Description: "Whoever registers the missing name, for example an abandoned cloud resource, controls what appears under your domain and can get certificates for it.",
		Remediation: "Delete the CNAME record, or create the resource it points to again.",
		References:  []string{"https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/Subdomain_takeover"}},

	// Consistency across servers
	{ID: "fleet.inconsistent", Category: scanner.CategoryFleet, Severity: medium, Title: "The addresses of this name use different certificates",
		Description: "One of the servers behind the name was missed when the certificate was renewed, so some visitors get errors and others don't.",
		Remediation: "Install the current certificate on the listed address and reload it. Let the renewal job update every server.",
		References:  []string{"https://letsencrypt.org/docs/integration-guide/"}},
	{ID: "fleet.address-down", Category: scanner.CategoryFleet, Severity: medium, Title: "One address of this name does not answer",
		Description: "DNS sends part of the visitors to an address where nothing answers. They wait for a timeout or see an error.",
		Remediation: "Repair the server, or remove its address from DNS. For an IPv6 address, check the firewall and the listen directive.",
		References:  []string{"https://www.rfc-editor.org/rfc/rfc8305"}},
	{ID: "fleet.shared-key", Category: scanner.CategoryFleet, Severity: low, Title: "Several certificates share one private key",
		Description: "If the key leaks from one server, all of these certificates have to be replaced at once.",
		Remediation: "Create a new key for every certificate; ACME clients do that by default (certbot: remove --reuse-key).",
		References:  []string{"https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final"}},
}

var byID = func() map[string]scanner.Rule {
	m := map[string]scanner.Rule{}
	for _, r := range Catalog {
		m[r.ID] = r
	}
	return m
}()

// Categories lists the names --only and --skip accept besides rule IDs.
func Categories() []string {
	var out []string
	for _, c := range scanner.AllCategories {
		out = append(out, string(c))
	}
	return out
}

// Lookup finds a rule by its ID.
func Lookup(id string) (scanner.Rule, bool) {
	r, ok := byID[id]
	return r, ok
}
