package node

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

const ikev2PoolSchema = `
CREATE TABLE IF NOT EXISTS identities (
  id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
  type INTEGER NOT NULL,
  data BLOB NOT NULL,
  UNIQUE (type, data)
);
CREATE TABLE IF NOT EXISTS pools (
  id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  start BLOB NOT NULL,
  end BLOB NOT NULL,
  timeout INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS addresses (
  id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
  pool INTEGER NOT NULL,
  address BLOB NOT NULL,
  identity INTEGER NOT NULL DEFAULT 0,
  acquired INTEGER NOT NULL DEFAULT 0,
  released INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS addresses_pool ON addresses (pool);
CREATE INDEX IF NOT EXISTS addresses_address ON addresses (address);
CREATE INDEX IF NOT EXISTS addresses_identity ON addresses (identity);
CREATE TABLE IF NOT EXISTS leases (
  id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
  address INTEGER NOT NULL,
  identity INTEGER NOT NULL,
  acquired INTEGER NOT NULL,
  released INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS attribute_pools (
  id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS attributes (
  id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
  identity INTEGER NOT NULL DEFAULT 0,
  pool INTEGER NOT NULL DEFAULT 0,
  type INTEGER NOT NULL,
  value BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS attributes_identity ON attributes (identity);
CREATE INDEX IF NOT EXISTS attributes_pool ON attributes (pool);
`

func writeIKEv2PoolSQL(database string, leases string) error {
	type lease struct {
		addr netip.Addr
		user string
	}
	var items []lease
	for _, text := range strings.Split(leases, "\n") {
		address, user, ok := strings.Cut(strings.TrimSpace(text), "=")
		if !ok || user == "" || strings.ContainsAny(user, "'\x00") {
			continue
		}
		parsed, err := netip.ParseAddr(address)
		if err != nil || !parsed.Is4() {
			continue
		}
		items = append(items, lease{parsed, user})
	}
	var sql strings.Builder
	sql.WriteString("BEGIN;\nDELETE FROM addresses WHERE pool IN (SELECT id FROM pools WHERE name='rebecca-ikev2');\nDELETE FROM pools WHERE name='rebecca-ikev2';\n")
	if len(items) > 0 {
		low, high := items[0].addr, items[0].addr
		for _, item := range items {
			if item.addr.Less(low) {
				low = item.addr
			}
			if high.Less(item.addr) {
				high = item.addr
			}
		}
		fmt.Fprintf(&sql, "INSERT INTO pools(name,start,end,timeout) VALUES('rebecca-ikev2',X'%x',X'%x',0);\n", low.As4(), high.As4())
		for _, item := range items {
			fmt.Fprintf(&sql, "INSERT OR IGNORE INTO identities(type,data) VALUES(%d,CAST('%s' AS BLOB));\n", ikev2PoolIdentityType(item.user), item.user)
			fmt.Fprintf(&sql, "INSERT INTO addresses(pool,address,identity,acquired,released) VALUES((SELECT id FROM pools WHERE name='rebecca-ikev2'),X'%x',(SELECT id FROM identities WHERE type=%d AND data=CAST('%s' AS BLOB)),0,1);\n", item.addr.As4(), ikev2PoolIdentityType(item.user), item.user)
		}
	}
	sql.WriteString("COMMIT;\n")
	cmd := exec.Command("sqlite3", database)
	cmd.Stdin = strings.NewReader(sql.String())
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func ikev2PoolIdentityType(user string) int {
	if strings.Contains(user, "@") {
		return 3
	}
	return 2
}
