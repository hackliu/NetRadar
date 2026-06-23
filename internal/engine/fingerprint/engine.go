package fingerprint

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"scantool/internal/model"
)

// DefaultNmapProbesPath returns the default search paths for the
// nmap-service-probes file. The engine tries each path in order and uses the
// first one found.
func DefaultNmapProbesPaths() []string {
	return []string{
		"/usr/share/nmap/nmap-service-probes",
		"/usr/local/share/nmap/nmap-service-probes",
		"C:\\Program Files\\Nmap\\nmap-service-probes",
		"C:\\Program Files (x86)\\Nmap\\nmap-service-probes",
	}
}

// DefaultProbesDataDir returns the directory where the engine caches probe
// data files, relative to the application data directory.
const DefaultProbesDataDir = "fingerprints"

// builtinNmapProbesBytes contains a minimal embedded set of nmap-compatible
// probe definitions used when no external probes file is available. This
// covers the most common service ports and protocols.
var builtinNmapProbesBytes = []byte(`Exclude 1-19,25,53,111,113,135,139,445,514,515,540,1025-1030,1025,1080,1433,1521,1720,1900,2049,3128,3306,3389,5432,5900,6000,6379,8080
Probe TCP NULL q||
rarity 1
ports 21,22,23,25,80,110,113,143,199,256,257,258,443,465,514,515,554,587,631,636,873,993,995,1024,1025,1080,1433,1521,1720,1723,1900,2049,2222,3268,3306,3389,4000,4848,5000,5432,5560,5900,6000,6379,6667,7070,8000,8080,8443,8888,9000,9090,9200,9999,10000,27017
match ssh m|^SSH-\d\.\d-| p/OpenSSH/ i/protocol $1/
softmatch ssh m|^SSH-| i/SSH protocol $1/

Probe TCP GetRequest q|GET / HTTP/1.0\r\n\r\n|
rarity 1
ports 80,81,82,83,84,85,86,87,88,89,90,280,300,311,383,443,444,591,593,631,901,1080,1220,1414,1741,1830,2301,2381,2809,2980,3028,3037,3057,3128,3443,3702,4000,4343,4443,4848,5000,5114,5250,5600,5800,5985,6080,6173,6767,6988,7000,7001,7070,7080,7100,7144,7145,7272,7510,7770,7777,7778,7779,8000,8001,8008,8010,8014,8028,8040,8080,8081,8082,8085,8088,8090,8118,8123,8161,8180,8181,8200,8222,8280,8300,8400,8443,8500,8600,8800,8880,8888,8980,9000,9001,9002,9043,9060,9080,9090,9091,9111,9200,9290,9443,9800,9988,9999,10000,10001,10002,10003,10443,11371,12345,12346,13080,13701,17000,34443,49152,49153,49154,49155,49156,49157
match http m|^HTTP/1\.[01] \d\d\d (?:[^\r\n]*\r\n)*?Server: ([^\r\n]+)| p/$1/ i/$1/
match http m|^HTTP/1\.[01] \d\d\d| p/HTTP server/ i/status $P(1)/
softmatch http m|^HTTP/1\.[01]| i/HTTP response/

Probe TCP GetRequest2 q|GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n|
rarity 1
ports 80,443,8080,8443,8000,8888
match http m|^HTTP/1\.[01] \d\d\d (?:[^\r\n]*\r\n)*?Server: ([^\r\n]+)| p/$1/ i/$1/
match http m|^HTTP/1\.[01] \d\d\d| p/HTTP server/

Probe TCP Help q|HELP\r\n|
rarity 2
ports 22,23,25,110,119,143,465,587,993,995,1723,2525,3306,5432
match smtp m|^214[ -]| p/SMTP/

Probe TCP SSLSessionReq q|\x16\x03\x00\x00\x53\x01\x00\x00\x4f\x03\x00\x42\x41\x4e\x4b\x4e\xe5\x8b\x79\xef\x38\x80\x8b\x9b\x86\x4f\x94\x40\x9b\x90\x50\xc3\xe0\xe5\xc2\xa0\x00\x00\x28\xc0\x09\xc0\x13\x00\x39\xc0\x0a\xc0\x14\x00\x35\x00\x2f\xc0\x05\xc0\x04\x00\x0a\x00\xff\x01\x00|
rarity 1
ports 443,465,563,585,636,853,989,990,992,993,994,995,2222,2376,3269,3389,4443,4848,4849,5443,5986,6443,6679,6697,7002,8001,8087,8089,8098,8243,8443,8883,9002,9443,10443,49152,49153,49154,49155,49156,49157
match ssl m|^\x16\x03[\x00-\x03]| p/TLS/ i/TLS handshake/

Probe TCP GenericLines q|\r\n\r\n|
rarity 2
ports 21,22,25,53,80,110,111,119,135,139,143,443,445,514,515,554,587,636,873,993,995,1025,1080,1433,1521,1720,1723,1900,2049,2222,3268,3306,3389,4000,4848,5000,5432,5560,5900,6000,6379,7070,8000,8080,8443,8888,9000,9090,9200,9999,10000
match ftp m|^220[ -]| p/FTP/
match smtp m|^220[ -]| p/SMTP/
match ssh m|^SSH-\d\.\d-| p/OpenSSH/
match pop3 m|^\+OK | p/POP3/
match imap m|^\* OK | p/IMAP/

Probe UDP DNSStatusRequest q|\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00|
rarity 3
ports 53
match dns m|^\x00\x00\x10\x00| p/DNS/

Probe TCP TerminalServerCookie q|\x03\0\0\x0b\x06\xe0\0\0\0\0\0|
rarity 3
ports 3389
match microsoft-rdp m|^\x03\0\0\x0b\x06\xd0| p/Microsoft Terminal Services/

Probe TCP SMBProgNeg q|\0\0\0\xa4\xffSMBr\0\0\0\0\x18C\xc8\0\0\0\0\0\0\0\0\0\0\0\0\0\0\xfe\xff\0\0\0\0\0\xb1\0\x02PC NETWORK PROGRAM 1.0\0\x02MICROSOFT NETWORKS 1.03\0\x02MICROSOFT NETWORKS 3.0\0\x02LANMAN1.0\0\x02LM1.2X002\0\x02Samba\0\x02NT LANMAN 1.0\0\x02NT LM 0.12\0|
rarity 5
ports 139,445
match smb m|^\0\0\0\xa4\xffSMBr| p/SMB/

Probe TCP Socks5Connect q|\x05\x01\x00|
rarity 5
ports 1080,1081,1082,9050
match socks5 m|^\x05\x00| p/SOCKS5/
match socks4 m|^\0\x5a| p/SOCKS4/

Probe TCP RTSPRequest q|OPTIONS / RTSP/1.0\r\nCSeq: 1\r\n\r\n|
rarity 4
ports 554,8554
match rtsp m|^RTSP/1\.0| p/RTSP/

Probe TCP SIPOptions q|OPTIONS sip:nm SIP/2.0\r\nVia: SIP/2.0/TCP nm;branch=foo\r\nFrom: <sip:nm@nm>;tag=root\r\nTo: <sip:nm2@nm2>\r\nCall-ID: 50000\r\nCSeq: 42 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\nContact: <sip:nm@nm>\r\nAccept: application/sdp\r\n\r\n|
rarity 5
ports 5060,5061
match sip m|^SIP/2\.0| p/SIP/

Probe TCP SSLSessionReq2 q|\x16\x03\x01\x00\x9f\x01\x00\x00\x9b\x03\x03\xe8\x0c\x6a\x22\x22\x4e\x8a\xa5\x7e\x10\xce\x45\x65\xbb\xdc\x50\x83\x35\xcc\x40\xe0\x29\x96\x2a\x12\x25\xa4\x56\x0c\xff\xbd\x5e\xf4\x8a\x00\x00\x74\xc0\x30\xc0\x2c\xc0\x28\xc0\x24\xc0\x14\xc0\x0a\x00\xa5\x00\xa3\x00\xa1\x00\x9f\x00\x6b\x00\x6a\x00\x69\x00\x68\x00\x39\x00\x38\x00\x37\x00\x36\x00\x9d\x00\x3d\x00\x35\x00\x84\x00\x9c\x00\x3c\x00\x2f\x00\xa9\x00\x9b\x00\x0a\x00\x05\x00\x04\x00\x8d\x00\x8c\x00\x8b\x00\x8a\x00\x9e\x00\x67\x00\x40\x00\x3f\x00\x3e\x00\x33\x00\x32\x00\x31\x00\x30\x00\x9a\x00\x99\x00\x98\x00\x97\x00\x45\x00\x44\x00\x43\x00\x42\x00\xc0\x2f\xc0\x2b\xc0\x27\xc0\x23\xc0\x13\xc0\x09\x00\xa4\x00\xa2\x00\xa0\x00\x9e\x00\x6d\x00\x6c\x00\xc0\x0d\xc0\x03\x01\x00|
rarity 1
ports 443,8443,9443,10443,4443,5443,6443,7443
match tls m|^\x16\x03[\x00-\x03]| p/TLS/

Probe TCP MySQLHandshake q|\x00\x00\x00\x00\x0a\x35\x2e\x35\x2e\x32\x2d\x6d\x32\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00|
rarity 5
ports 3306
match mysql m|^.\0\0\0\xff.| p/MySQL/

Probe TCP PostgreSQL q|\0\0\0\x08\x04\xd2\x16\x2f|
rarity 5
ports 5432
match postgresql m|^E| p/PostgreSQL/

Probe TCP Redis q|PING\r\n|
rarity 5
ports 6379
match redis m|^\+PONG| p/Redis key-value store/

Probe TCP MongoDB q|\x3f\0\0\0\0\0\0\0\0\0\0\0\xd4\x07\0\0\0\0\0\0admin.$cmd\0\0\0\0\0\x01\0\0\0\x0aisMaster\0\x01\0\0\0\0\0\0\0\0|
rarity 5
ports 27017,27018,27019
match mongodb m|^\x3f\0\0\0| p/MongoDB/

Probe TCP Memcached q|stats\r\n|
rarity 5
ports 11211
match memcached m|^STAT pid| p/Memcached/

Probe TCP Elasticsearch q|GET / HTTP/1.1\r\nHost: localhost\r\n\r\n|
rarity 5
ports 9200,9300
match elasticsearch m|"cluster_name"| p/Elasticsearch/
match elasticsearch m|"tagline" : "You Know, for Search"| p/Elasticsearch/

Probe TCP MSSQLPreLogin q|\x12\x01\x00\x34\x00\x00\x00\x00\x00\x00\x15\x00\x06\x01\x00\x1b\x00\x01\x02\x00\x1c\x00\x0c\x03\x00\x28\x00\x04\xff\x08\x00\x01\x55\x00\x00\x00\x4d\x53\x53\x51\x4c\x53\x65\x72\x76\x65\x72\x00\x48\x0b\x00\x00|
rarity 4
ports 1433
match mssql m|^\x04\x01| p/Microsoft SQL Server/ i/TDS prelogin response/

Probe TCP OracleTNSConnect q|\x00\x5b\x00\x00\x01\x00\x00\x00\x01\x38\x01\x2c\x00\x00\x08\x00\x7f\xff\x7f\x08\x00\x00\x01\x00\x00\x20\x00\x3a\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00|
rarity 5
ports 1521
match oracle-tns m|^\x00\x5b| p/Oracle TNS Listener/ i/TNS connect response/

Probe TCP CassandraCQL q|\x03\x00\x00\x12\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x80\x00|
rarity 6
ports 9042
match cassandra m|^\x83\x00\x00| p/Apache Cassandra/ i/CQL native protocol/

Probe TCP CouchDBHTTP q|GET / HTTP/1.0\r\nHost: localhost\r\n\r\n|
rarity 5
ports 5984
match couchdb m|"couchdb"\s*:\s*"Welcome"| p/Apache CouchDB/
match couchdb m|"couchdb"\s*:\s*"([^"]+)"| p/Apache CouchDB/ v/$1/

Probe TCP RedisINFO q|*1\r\n$4\r\nINFO\r\n|
rarity 5
ports 6379
match redis m|redis_version:(\d+\.\d+\.\d+)| p/Redis key-value store/ v/$1/
match redis m|^\+PONG| p/Redis key-value store/

Probe TCP ESVersionQuery q|GET / HTTP/1.0\r\nHost: localhost\r\n\r\n|
rarity 4
ports 9200,9300
match elasticsearch m|"cluster_name"\s*:\s*"([^"]+)"| p/Elasticsearch/ i/cluster $1/
match elasticsearch m|"version"\s*:\s*\{[^}]*"number"\s*:\s*"([^"]+)"| p/Elasticsearch/ v/$1/
match elasticsearch m|"tagline"\s*:\s*"([^"]+)"| p/Elasticsearch/ i/$1/

Probe TCP RDPNegotiate q|\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00|
rarity 3
ports 3389
match rdp m|^\x03\x00\x00\x13\x0e\xd0| p/Microsoft RDP/ i/RDP negotiation/

Probe TCP VNCRFB q||
rarity 4
ports 5900,5901,5902,5903,5904,5905,5906,5907,5908,5909,5910
match vnc m|^RFB (\d{3})\.(\d{3})| p/VNC/ v/$1.$2/ i/RFB protocol $1.$2/

Probe TCP TelnetBanner q||
rarity 2
ports 23
match telnet m|^\xff\xfd[\x00-\x1f]| p/Telnet/ i/Telnet IAC negotiation/
match telnet m|^\xff\xfb[\x00-\x1f]| p/Telnet/ i/Telnet IAC negotiation/
match telnet m|^.*(?:login|password|username)[: ]| p/Telnet/ i/Login prompt/

Probe UDP IPMIPing q|\x06\x00\xff\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x09\x20\x18\xc8\x81\x00\x38\x8e\x04\xb5|
rarity 7
ports 623
match ipmi m|^\x06\x00\xff\x07| p/IPMI/ i/RMCP response/

Probe TCP X11Connect q|\x6c\x00\x0b\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00|
rarity 6
ports 6000,6001,6002,6003,6004,6005,6010
match x11 m|^\x01\x00\x0b\x00| p/X11/ i/X Window System/

Probe TCP RadminConnect q|\x01\x00\x00\x00\x01\x00\x00\x00\x08\x00\x00\x00\x01\x00\x00\x00|
rarity 7
ports 4899
match radmin m|^\x01\x00\x00\x00| p/Radmin/ i/Radmin server/

Probe TCP DNSVersionBind q|\x00\x00\x10\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03|
rarity 4
ports 53
match dns m|^\x00\x00\x10\x00| p/DNS/ i/version.bind response/

Probe UDP NTPStatus q|\xe3\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00|
rarity 4
ports 123
match ntp m|^\xe4| p/NTP/ i/NTP response/

Probe TCP LDAPSearch q|\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x02\x04\x00\x80\x00|
rarity 4
ports 389
sslports 636
match ldap m|^\x30| p/LDAP/ i/LDAP ASN.1 response/

Probe TCP KerberosASREQ q|\x6a\x82\x00\x00\x30\x82\x00\x00\xa1\x03\x02\x01\x05\xa2\x03\x02\x01\x0a\xa3\x82\x00\x00\x30\x82\x00\x00\xa0\x82\x00\x00\x30\x82\x00\x00\xa1\x82\x00\x00\x04\x82\x00\x00test\xa2\x82\x00\x00\x30\x82\x00\x00\xa0\x03\x02\x01\x10\xa1\x03\x02\x01\x01\xa2\x82\x00\x00\x04\x82\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00|
rarity 6
ports 88
match kerberos m|^\x6b\x82| p/Kerberos/ i/Kerberos KDC/

Probe UDP KerberosASREQ q|\x6a\x82\x00\x00\x30\x82\x00\x00\xa1\x03\x02\x01\x05\xa2\x03\x02\x01\x0a\xa3\x82\x00\x00\x30\x82\x00\x00\xa0\x82\x00\x00\x30\x82\x00\x00\xa1\x82\x00\x00\x04\x82\x00\x00test\xa2\x82\x00\x00\x30\x82\x00\x00\xa0\x03\x02\x01\x10\xa1\x03\x02\x01\x01\xa2\x82\x00\x00\x04\x82\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00|
rarity 6
ports 88
match kerberos m|^\x6b\x82| p/Kerberos/ i/Kerberos KDC/

Probe TCP DockerVersion q|GET /version HTTP/1.0\r\nHost: localhost\r\n\r\n|
rarity 6
ports 2375,2376
match docker m|"ApiVersion"| p/Docker/ i/Docker API/
match docker m|"Version"\s*:\s*"([^"]+)"| p/Docker/ v/$1/

Probe TCP KubernetesVersion q|GET /version HTTP/1.0\r\nHost: localhost\r\n\r\n|
rarity 6
ports 6443,8443,443
match kubernetes m|"major"\s*:\s*"(\d+)"| p/Kubernetes/ i/Kubernetes API/
match kubernetes m|"gitVersion"\s*:\s*"([^"]+)"| p/Kubernetes/ v/$1/

Probe TCP EtcdVersion q|GET /version HTTP/1.0\r\nHost: localhost\r\n\r\n|
rarity 6
ports 2379
match etcd m|"etcdserver"\s*:\s*"([^"]+)"| p/etcd/ v/$1/
match etcd m|"etcdcluster"| p/etcd/

Probe TCP ConsulLeader q|GET /v1/status/leader HTTP/1.0\r\nHost: localhost\r\n\r\n|
rarity 6
ports 8500
match consul m|"(\d+\.\d+\.\d+\.\d+:\d+)"| p/Consul/ i/leader $1/
match consul m|"Consul"| p/Consul/

Probe UDP DHCPDiscover q|\x01\x01\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x63\x82\x53\x63\x35\x01\x01|
rarity 5
ports 67
match dhcp m|^\x02\x01\x06| p/DHCP/ i/DHCP Offer/

Probe UDP SNMPGetNext q|\x30\x26\x02\x01\x01\x04\x06\x70\x75\x62\x6c\x69\x63\xa0\x19\x02\x02\x04\x00\x02\x01\x00\x02\x01\x00\x30\x0d\x30\x0b\x06\x07\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00|
rarity 4
ports 161
match snmp m|^\x30| p/SNMP/ i/SNMP response/

Probe UDP TFTPRead q|\x00\x01\x62\x6f\x6f\x74\x2e\x69\x6e\x69\x00\x6f\x63\x74\x65\x74\x00|
rarity 7
ports 69
match tftp m|^\x00\x03| p/TFTP/ i/TFTP data/
match tftp m|^\x00\x04| p/TFTP/ i/TFTP ACK/
match tftp m|^\x00\x05| p/TFTP/ i/TFTP error/

Probe TCP IMAPCapability q|a001 CAPABILITY\r\n|
rarity 3
ports 143,993
match imap m|^\* CAPABILITY| p/IMAP/ i/IMAP CAPABILITY/
match imap m|^\* OK| p/IMAP/

Probe TCP POP3Capa q|CAPA\r\n|
rarity 3
ports 110,995
match pop3 m|^\+OK| p/POP3/ i/POP3 CAPA/
match pop3 m|^-ERR| p/POP3/

Probe TCP SMTPEHLO q|EHLO scan.local\r\n|
rarity 2
ports 25,465,587,2525
match smtp m|^250[ -]| p/SMTP/ i/SMTP EHLO/
match smtp m|^220[ -]| p/SMTP/ i/SMTP banner/

Probe TCP HTTPAdvanced q|GET / HTTP/1.0\r\nHost: localhost\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n|
rarity 1
ports 80,443,8080,8443,8000,8888,3000,4000,5000,9000
match http m|^HTTP/1\.[01] \d\d\d [^\r\n]*\r\n(?:[^\r\n]*\r\n)*Server: Apache/([\d.]+)| p/Apache httpd/ v/$1/ i/Apache $1/
match http m|^HTTP/1\.[01] \d\d\d [^\r\n]*\r\n(?:[^\r\n]*\r\n)*Server: nginx/([\d.]+)| p/nginx/ v/$1/ i/nginx $1/
match http m|^HTTP/1\.[01] \d\d\d [^\r\n]*\r\n(?:[^\r\n]*\r\n)*Server: Microsoft-IIS/([\d.]+)| p/Microsoft IIS/ v/$1/ i/IIS $1/
match http m|^HTTP/1\.[01] \d\d\d [^\r\n]*\r\n(?:[^\r\n]*\r\n)*Server: Apache-Coyote/([\d.]+)| p/Apache Tomcat/ v/$1/ i/Apache-Coyote $1/
match http m|^HTTP/1\.[01] \d\d\d [^\r\n]*\r\n(?:[^\r\n]*\r\n)*Server: Jetty\(([\d.]+)| p/Jetty/ v/$1/ i/Jetty $1/
match http m|^HTTP/1\.[01] \d\d\d [^\r\n]*\r\n(?:[^\r\n]*\r\n)*Server: (?:WildFly|JBoss)[/\s]?([\d.]+)| p/JBoss WildFly/ v/$1/ i/JBoss/
match http m|^HTTP/1\.[01] \d\d\d [^\r\n]*\r\n(?:[^\r\n]*\r\n)*Server: LiteSpeed| p/LiteSpeed/ i/LiteSpeed/
match http m|^HTTP/1\.[01] \d\d\d [^\r\n]*\r\n(?:[^\r\n]*\r\n)*Server: Caddy| p/Caddy/ i/Caddy/
match http m|^HTTP/1\.[01] \d\d\d [^\r\n]*\r\n(?:[^\r\n]*\r\n)*Server: ([^\r\n]+)| p/$1/ i/$1/
match http m|^HTTP/1\.[01] \d\d\d| p/HTTP server/

Probe TCP ModbusReadHoldingRegisters q|\x00\x01\x00\x00\x00\x06\x01\x03\x00\x00\x00\x01|
rarity 6
ports 502
match modbus m|^\x00\x01\x00\x00\x00\x05\x01\x03| p/Modbus/ i/Modbus TCP/

Probe UDP BACnetWhoIs q|\x81\x0a\x00\x10\x00\x01\x04\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff|
rarity 7
ports 47808
match bacnet m|^\x81\x0a\x00\x10| p/BACnet/ i/Building Automation/

Probe TCP EtherNetIPListIdentity q|\x63\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00|
rarity 6
ports 44818
match ethernet-ip m|^\x63\x00| p/EtherNet/IP/ i/ListIdentity response/

Probe TCP SiemensS7COTP q|\x03\x00\x00\x16\x11\xe0\x00\x00\x00\x01\x00\xc1\x02\x01\x00\xc2\x02\x03\x00\xc0\x01\x0a|
rarity 6
ports 102
match siemens-s7 m|^\x03\x00\x00\x16\x11\xd0| p/Siemens S7/ i/ISO-TSAP/

Probe TCP OPCUAHello q|HEL\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00|
rarity 6
ports 4840
match opcua m|^ACK\x00| p/OPC UA/ i/OPC Unified Architecture/
match opcua m|^ERR| p/OPC UA/

Probe TCP DNP3Request q|\x05\x64\x05\xc0\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00|
rarity 8
ports 20000
match dnp3 m|^\x05\x64| p/DNP3/ i/Distributed Network Protocol/

Probe TCP AMQPConnect q|AMQP\x00\x00\x09\x01|
rarity 6
ports 5672,5671
match amqp m|^AMQP| p/RabbitMQ/ i/AMQP/

Probe TCP MQTTCONNECT q|\x10\x20\x00\x06\x4d\x51\x49\x73\x64\x70\x03\x02\x00\x3c\x00\x0a\x6d\x71\x74\x74\x2d\x73\x63\x61\x6e|
rarity 5
ports 1883,8883
match mqtt m|^\x20\x02\x00\x00| p/MQTT/ i/MQTT broker/

Probe TCP RsyncHello q|@RSYNCD: 29\n|
rarity 6
ports 873
match rsync m|^@RSYNCD: | p/rsync/ i/rsync daemon/

Probe TCP MariaDBHandshake q|\x00\x00\x00\x00\x0a\x35\x2e\x35\x2e\x35\x2d\x4d\x61\x72\x69\x61\x44\x42\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00|
rarity 5
ports 3306
match mariadb m|MariaDB| p/MariaDB/ i/MariaDB/
match mysql m|^.\x00\x00\x00\x0a(\d+\.\d+\.\d+)| p/MySQL/ v/$1/

Probe TCP PostgreSQLStartup q|\x00\x00\x00\x54\x00\x03\x00\x00\x75\x73\x65\x72\x00\x73\x63\x61\x6e\x00\x64\x61\x74\x61\x62\x61\x73\x65\x00\x73\x63\x61\x6e\x00\x61\x70\x70\x6c\x69\x63\x61\x74\x69\x6f\x6e\x5f\x6e\x61\x6d\x65\x00\x73\x63\x61\x6e\x74\x6f\x6f\x6c\x00\x63\x6c\x69\x65\x6e\x74\x5f\x65\x6e\x63\x6f\x64\x69\x6e\x67\x00\x55\x54\x46\x38\x00\x00|
rarity 4
ports 5432
match postgresql m|^R| p/PostgreSQL/ i/PostgreSQL authentication/
match postgresql m|^E| p/PostgreSQL/ i/PostgreSQL error/

Probe TCP RedisPINGResp q|*1\r\n$4\r\nPING\r\n|
rarity 4
ports 6379
match redis m|^\+PONG| p/Redis key-value store/ i/Redis PONG response/
match redis m|^-ERR| p/Redis key-value store/ i/Redis error/

Probe TCP MemcachedStats2 q|stats\r\n|
rarity 4
ports 11211
match memcached m|^STAT pid\s+(\d+)| p/Memcached/ i/pid $1/
match memcached m|^STAT version\s+(\S+)| p/Memcached/ v/$1/
match memcached m|^STAT | p/Memcached/

Probe TCP MongoDBIsMaster q|\x3f\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00\x00\x00\x00\x00admin\x00\x24\x63\x6d\x64\x00\x00\x00\x00\x00\x01\x00\x00\x00\x0a\x69\x73\x4d\x61\x73\x74\x65\x72\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00|
rarity 4
ports 27017,27018,27019
match mongodb m|^\x3f\x00\x00\x00| p/MongoDB/ i/MongoDB wire protocol/
match mongodb m|"version"\s*:\s*"(\d+\.\d+\.\d+)| p/MongoDB/ v/$1/

Probe TCP RemoteAdmin q||
rarity 8
ports 5938
match teamviewer m|^\x00\x01\x04\x00\x02\x00\x00\x00| p/TeamViewer/
match anydesk m|^\x00\x01\x02\x00| p/AnyDesk/

`)

// FingerprintEngine is the core service identification engine. It holds parsed
// probe definitions, manages response matching, and coordinates TLS and HTTP
// analysis.
type FingerprintEngine struct {
	mu sync.RWMutex

	// cfg is the fingerprint configuration.
	cfg model.FingerprintConfig

	// probes is the full list of parsed probes (built-in + custom).
	probes []Probe

	// customProbes are user-defined probes that take priority in matching.
	customProbes []Probe

	// compiled contains pre-compiled regexes for all probes.
	compiled []compiledProbe

	// compiledCustom contains pre-compiled regexes for custom probes.
	compiledCustom []compiledProbe

	// regexCache caches compiled regular expressions.
	regexCache *regexCache

	// debugRecords stores probe attempt and match debug information when
	// debug mode is enabled.
	debugRecords []DebugRecord
}

// DebugRecord captures the details of a single probe attempt for debugging.
type DebugRecord struct {
	// Target is the IP address being probed.
	Target netip.Addr

	// Port is the port number being probed.
	Port int

	// Protocol is the transport protocol.
	Protocol string

	// ProbeName is the name of the probe that was sent.
	ProbeName string

	// PayloadSent is the actual payload bytes sent.
	PayloadSent []byte

	// ResponseReceived is the raw response bytes, if any.
	ResponseReceived []byte

	// MatchResult is the match result, or nil if no match was found.
	MatchResult *MatchResult

	// Error is any error that occurred during the probe.
	Error string

	// Timestamp is when the probe attempt occurred.
	Timestamp time.Time
}

// NewEngine creates a new FingerprintEngine with the given configuration.
// It attempts to load the nmap-service-probes file from the default system
// locations and applies any custom probe files specified in the config.
//
// The engine is ready to identify services once constructed; no additional
// initialization is required.
func NewEngine(cfg model.FingerprintConfig) (*FingerprintEngine, error) {
	engine := &FingerprintEngine{
		cfg:        cfg,
		regexCache: newRegexCache(),
	}

	// Load nmap-service-probes if enabled.
	if cfg.EnableNmapProbes {
		if err := engine.loadNmapProbes(); err != nil {
			// Log a warning but continue; the engine can work with custom
			// probes alone.
			logWarning("failed to load nmap probes: %v", err)
		}
	}

	// Load custom probe files.
	for _, path := range cfg.CustomProbeFiles {
		if err := engine.loadCustomProbes(path); err != nil {
			return nil, fmt.Errorf("load custom probes from %s: %w", path, err)
		}
	}

	// Compile all probes.
	engine.recompile()

	return engine, nil
}

// loadNmapProbes attempts to find and parse the nmap-service-probes file from
// the default system locations. If no file is found, it falls back to the
// built-in embedded probe definitions.
func (e *FingerprintEngine) loadNmapProbes() error {
	var r io.Reader

	// Try default paths.
	for _, path := range DefaultNmapProbesPaths() {
		f, err := os.Open(path)
		if err == nil {
			defer f.Close()
			r = f
			break
		}
	}

	if r == nil {
		// Fall back to built-in probes.
		r = bytes.NewReader(builtinNmapProbesBytes)
	}

	probes, err := ParseProbes(r)
	if err != nil {
		return fmt.Errorf("parse probes: %w", err)
	}

	e.probes = probes
	return nil
}

// LoadProbesFromReader parses probe definitions from the given reader and
// replaces the current built-in probe set. This is useful for loading probes
// from a custom path or an embedded filesystem.
func (e *FingerprintEngine) LoadProbesFromReader(r io.Reader) error {
	probes, err := ParseProbes(r)
	if err != nil {
		return fmt.Errorf("parse probes: %w", err)
	}

	e.mu.Lock()
	e.probes = probes
	e.mu.Unlock()

	e.recompile()
	return nil
}

// LoadCustomProbesFromPath loads custom probe definitions from a JSON file.
// Custom probes take priority over built-in nmap probes during matching.
func (e *FingerprintEngine) LoadCustomProbesFromPath(path string) error {
	return e.loadCustomProbes(path)
}

// loadCustomProbes reads and parses a custom probes JSON file and adds the
// probes to the engine's custom probe set.
func (e *FingerprintEngine) loadCustomProbes(path string) error {
	probes, err := LoadCustomProbes(path)
	if err != nil {
		return err
	}

	e.mu.Lock()
	e.customProbes = append(e.customProbes, probes...)
	e.mu.Unlock()

	e.recompile()
	return nil
}

// recompile rebuilds the compiled probe lists from the raw Probe data.
func (e *FingerprintEngine) recompile() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.compiled = compileProbes(e.probes, e.regexCache)
	e.compiledCustom = compileProbes(e.customProbes, e.regexCache)
}

// Identify attempts to identify the service running on the given target
// address and port. It sends the appropriate probes based on the port and
// protocol, matches the response against known service signatures, and returns
// a PortResult with the identification details.
//
// If the protocol is empty, it defaults to "tcp".
//
// The banner parameter, if non-empty, is used as the response for matching
// without sending any probes. This is useful when a banner has already been
// collected by the port scanner.
func (e *FingerprintEngine) Identify(ctx context.Context, target netip.Addr, port int, protocol string, banner []byte) *model.PortResult {
	if protocol == "" {
		protocol = "tcp"
	}
	protocol = strings.ToLower(protocol)

	result := &model.PortResult{
		IP:       target,
		Port:     port,
		Protocol: protocol,
		Timestamp: time.Now(),
	}

	// If we have a banner, try matching directly.
	var response []byte
	if len(banner) > 0 {
		response = banner
	} else {
		// Try sending probes to elicit a response.
		resp, err := e.sendProbes(ctx, target, port, protocol)
		if err != nil {
			if e.cfg.DebugMode {
				e.recordDebug(DebugRecord{
					Target:    target,
					Port:      port,
					Protocol:  protocol,
					Error:     err.Error(),
					Timestamp: time.Now(),
				})
			}
			return result
		}
		response = resp
	}

	if len(response) == 0 {
		return result
	}

	// Match the response.
	e.mu.RLock()
	compiledCustom := make([]compiledProbe, len(e.compiledCustom))
	copy(compiledCustom, e.compiledCustom)
	compiledBuiltin := make([]compiledProbe, len(e.compiled))
	copy(compiledBuiltin, e.compiled)
	e.mu.RUnlock()

	// Try custom probes first (higher priority).
	matchResult := matchResponse(compiledCustom, port, protocol, response, false)
	if matchResult == nil {
		// Try built-in probes.
		matchResult = matchResponse(compiledBuiltin, port, protocol, response, false)
	}

	if matchResult != nil {
		result.Service = matchResult.Service
		result.Application = matchResult.Product
		result.Version = matchResult.Version
		result.ExtraInfo = matchResult.ExtraInfo
		result.Hostname = matchResult.Hostname
		result.OSType = matchResult.OSType
		result.DeviceType = matchResult.DeviceType
		result.FingerprintConfidence = matchResult.Confidence

		if e.cfg.DebugMode {
			e.recordDebug(DebugRecord{
				Target:           target,
				Port:             port,
				Protocol:         protocol,
				ProbeName:        matchResult.ProbeName,
				ResponseReceived: response,
				MatchResult:      matchResult,
				Timestamp:        time.Now(),
			})
		}
	}

	// Perform TLS analysis if configured and the port is a common TLS port.
	if e.cfg.TLSAnalysis && (port == 443 || port == 8443 || port == 465 || port == 993 || port == 995 || port == 636) {
		if certInfo, tlsVersions, cipherSuites := AnalyzeTLSFull(ctx, target, port, e.cfg.Timeout, e.cfg.EnumerateCipherSuites); certInfo != nil {
			result.TLSEnabled = true
			result.TLSCert = certInfo
			result.TLSVersions = tlsVersions
			result.CipherSuites = cipherSuites
		}
	}

	// Perform HTTP analysis for web ports if we have an HTTP-like service.
	if result.Service == "http" || result.Service == "https" ||
		port == 80 || port == 443 || port == 8080 || port == 8443 {
		isTLS := result.Service == "https" || port == 443 || port == 8443
		if httpInfo := AnalyzeHTTP(ctx, target, port, isTLS, e.cfg.Timeout); httpInfo != nil {
			result.HTTPStatus = httpInfo.StatusCode
			result.HTTPTitle = httpInfo.Title
			result.HTTPServer = httpInfo.Server
			result.HTTPTechStack = httpInfo.TechStack
			result.FaviconHash = httpInfo.FaviconHash
		}
	}

	return result
}

// sendProbes sends the appropriate probes for the given port and protocol,
// collects the response, and returns it for matching.
func (e *FingerprintEngine) sendProbes(ctx context.Context, target netip.Addr, port int, protocol string) ([]byte, error) {
	e.mu.RLock()
	probes := make([]Probe, 0, len(e.customProbes)+len(e.probes))
	probes = append(probes, e.customProbes...)
	probes = append(probes, e.probes...)
	e.mu.RUnlock()

	// Filter to probes that match this port/protocol.
	var candidates []Probe
	for _, p := range probes {
		if p.Protocol != protocol {
			continue
		}
		if len(p.Ports) == 0 && len(p.SSLPorts) == 0 {
			// Universal probe, but skip NULL probes for response elicitation
			// since they produce no payload.
			if len(p.Payload) == 0 {
				continue
			}
			candidates = append(candidates, p)
			continue
		}
		for _, pp := range p.Ports {
			if pp == port && len(p.Payload) > 0 {
				candidates = append(candidates, p)
				break
			}
		}
		for _, sp := range p.SSLPorts {
			if sp == port && len(p.Payload) > 0 {
				candidates = append(candidates, p)
				break
			}
		}
	}

	// Limit the number of probes sent.
	const maxProbes = 5
	if len(candidates) > maxProbes {
		candidates = candidates[:maxProbes]
	}

	addr := netip.AddrPortFrom(target, uint16(port))
	for _, probe := range candidates {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}

		resp, err := sendProbe(ctx, addr, probe, e.cfg.Timeout)
		if err != nil {
			if e.cfg.DebugMode {
				e.recordDebug(DebugRecord{
					Target:      target,
					Port:        port,
					Protocol:    protocol,
					ProbeName:   probe.Name,
					PayloadSent: probe.Payload,
					Error:       err.Error(),
					Timestamp:   time.Now(),
				})
			}
			continue
		}

		if len(resp) > 0 {
			if e.cfg.DebugMode {
				e.recordDebug(DebugRecord{
					Target:           target,
					Port:             port,
					Protocol:         protocol,
					ProbeName:        probe.Name,
					PayloadSent:      probe.Payload,
					ResponseReceived: resp,
					Timestamp:        time.Now(),
				})
			}
			return resp, nil
		}
	}

	return nil, nil
}

// sendProbe sends a single probe payload to the target and reads the response.
func sendProbe(ctx context.Context, addr netip.AddrPort, probe Probe, timeout time.Duration) ([]byte, error) {
	// This is a placeholder for the actual network I/O. In production, this
	// would use netutil.SendTCPProbe / SendUDPProbe.
	// For now we provide a minimal implementation that performs the connection.
	conn, err := dialContext(ctx, addr.String(), probe.Protocol, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	// Set read deadline.
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	} else {
		conn.SetDeadline(time.Now().Add(timeout))
	}

	// Send the probe payload.
	if len(probe.Payload) > 0 {
		if _, err := conn.Write(probe.Payload); err != nil {
			return nil, fmt.Errorf("write probe: %w", err)
		}
	}

	// Read the response.
	var buf [65536]byte
	n, err := conn.Read(buf[:])
	if err != nil {
		// Timeout or connection close without data is not an error for
		// fingerprinting purposes.
		if isTimeout(err) || isEOF(err) {
			if n > 0 {
				resp := make([]byte, n)
				copy(resp, buf[:n])
				return resp, nil
			}
			return nil, nil
		}
		return nil, fmt.Errorf("read response: %w", err)
	}

	if n == 0 {
		return nil, nil
	}

	resp := make([]byte, n)
	copy(resp, buf[:n])
	return resp, nil
}

// netConn abstracts the net.Conn interface to allow test doubles.
type netConn interface {
	Read(b []byte) (n int, err error)
	Write(b []byte) (n int, err error)
	Close() error
	SetDeadline(t time.Time) error
}

// dialContext establishes a TCP or UDP connection to the target address.
func dialContext(ctx context.Context, addr, protocol string, timeout time.Duration) (netConn, error) {
	switch protocol {
	case "tcp":
		var d net.Dialer
		d.Timeout = timeout
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		return conn, nil
	case "udp":
		var d net.Dialer
		d.Timeout = timeout
		conn, err := d.DialContext(ctx, "udp", addr)
		if err != nil {
			return nil, err
		}
		return conn, nil
	default:
		return nil, fmt.Errorf("unsupported protocol: %s", protocol)
	}
}

// isTimeout checks if an error is a timeout error.
func isTimeout(err error) bool {
	if err == nil {
		return false
	}
	type timeout interface {
		Timeout() bool
	}
	t, ok := err.(timeout)
	return ok && t.Timeout()
}

// isEOF checks if an error is an EOF error.
func isEOF(err error) bool {
	if err == nil {
		return false
	}
	return err.Error() == "EOF"
}

// SetDebugMode enables or disables debug recording of probe attempts.
func (e *FingerprintEngine) SetDebugMode(enabled bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cfg.DebugMode = enabled
	if !enabled {
		e.debugRecords = nil
	}
}

// DebugRecords returns a copy of all recorded debug entries. The returned
// slice is safe to read and modify without affecting the engine.
func (e *FingerprintEngine) DebugRecords() []DebugRecord {
	e.mu.RLock()
	defer e.mu.RUnlock()
	records := make([]DebugRecord, len(e.debugRecords))
	copy(records, e.debugRecords)
	return records
}

// ClearDebugRecords clears all recorded debug entries.
func (e *FingerprintEngine) ClearDebugRecords() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.debugRecords = nil
}

// recordDebug appends a debug record. Caller must hold at least a read lock;
// this method acquires a write lock internally.
func (e *FingerprintEngine) recordDebug(record DebugRecord) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.debugRecords = append(e.debugRecords, record)
}

// ProbeCount returns the total number of loaded probes (built-in + custom).
func (e *FingerprintEngine) ProbeCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.probes) + len(e.customProbes)
}

// DefaultProbesDataPath returns the default directory for probe data files,
// resolving against the given base data directory.
func DefaultProbesDataPath(dataDir string) string {
	return filepath.Join(dataDir, DefaultProbesDataDir)
}
