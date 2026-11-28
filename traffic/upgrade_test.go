package traffic

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

// openLegacyIndex builds the index exactly as the pre-reclamation Open did: a
// plain-path DSN, pragmas via the pool, and auto_vacuum left at its default 0.
func openLegacyIndex(t *testing.T, dir string) *sql.DB {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "_index"), 0o755); err != nil {
		t.Fatal(err)
	}
	old, err := sql.Open("sqlite", filepath.Join(dir, "_index", "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"PRAGMA journal_mode=WAL", "PRAGMA busy_timeout=5000"} {
		if _, err := old.Exec(p); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := old.Exec(indexSchema); err != nil {
		t.Fatal(err)
	}
	return old
}

// TestUpgradeFromOldInstall guards the upgrade path. Open now names the database
// through a file: URI so per-connection pragmas can ride in the DSN, and a
// driver that did not treat that as a URI would quietly open a file literally
// named "file:/..." -- an empty index, with every recorded exchange apparently
// gone. The assertions below are what prove that does not happen.
func TestUpgradeFromOldInstall(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "_index", "index.sqlite")
	old := openLegacyIndex(t, dir)
	if _, err := old.Exec(ftsSchema); err != nil {
		t.Fatal(err)
	}

	for i, row := range [][]any{
		{"1700000000-0001", "old.example.com", ""},
		{"1700000000-0002", "old.example.com", ""},
		{"1700000000-0003", "legacy.example.com", "legacy.example.com/GET/x"},
	} {
		if _, err := old.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,'GET','/x','http://x/x',200,'text/html',0,9,?)`, row[0], 1700000000+i, row[1], row[2]); err != nil {
			t.Fatal(err)
		}
		if _, err := old.Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body)
VALUES(?,'GET /x','','HTTP 200','\u8001\u6570\u636E\u6B63\u6587')`, row[0]); err != nil {
			t.Fatal(err)
		}
		if _, err := old.Exec(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`, i+1, "\u8001\u6570\u636E\u6B63\u6587 secret-token"); err != nil {
			t.Fatal(err)
		}
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	stat, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("\u65B0\u7248\u672C\u65E0\u6CD5\u6253\u5F00\u65E7\u5E93: %v", err)
	}
	defer tr.Close()

	if st2, err := os.Stat(path); err != nil || st2.Size() == 0 {
		t.Fatalf("\u539F\u7D22\u5F15\u6587\u4EF6\u5F02\u5E38: size=%v err=%v", st2, err)
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, "_index")); len(entries) > 3 {
		for _, e := range entries {
			t.Logf("_index \u4E0B: %s", e.Name())
		}
		t.Fatal("_index \u4E0B\u51FA\u73B0\u4E86\u9884\u671F\u5916\u7684\u6587\u4EF6,DSN \u53EF\u80FD\u6307\u5411\u4E86\u522B\u7684\u5E93")
	}
	t.Logf("\u65E7\u5E93 %d \u5B57\u8282,\u65B0\u7248\u672C\u63A5\u7BA1\u540E\u4ECD\u662F\u540C\u4E00\u6587\u4EF6", stat.Size())

	n, err := tr.Count()
	if err != nil || n != 3 {
		t.Fatalf("Count=(%d,%v),\u5E94\u4E3A (3,nil) ---- \u5386\u53F2\u6D41\u91CF\u4E22\u5931", n, err)
	}

	if tr.fts {
		rows, err := tr.query("old.example.com", "", "secret-token", 0, 10)
		if err != nil {
			t.Fatalf("\u5386\u53F2\u5168\u6587\u641C\u7D22\u5931\u8D25: %v", err)
		}
		if len(rows) != 2 {
			t.Fatalf("\u5386\u53F2\u5168\u6587\u641C\u7D22\u547D\u4E2D %d \u6761,\u5E94\u4E3A 2", len(rows))
		}
	}

	if _, resp, err := tr.Get("1700000000-0001"); err != nil {
		t.Fatalf("\u8BFB\u53D6\u5386\u53F2\u6B63\u6587\u5931\u8D25: %v", err)
	} else if resp == "" {
		t.Fatal("\u5386\u53F2\u54CD\u5E94\u4E3A\u7A7A")
	}

	if tr.incrementalVacuum {
		t.Fatal("\u65E7\u5E93\u88AB\u8BEF\u5224\u4E3A\u5DF2\u542F\u7528\u589E\u91CF\u56DE\u6536")
	}

	deleted, err := tr.DeleteHostsExact([]string{"old.example.com"})
	if err != nil || deleted != 2 {
		t.Fatalf("DeleteHostsExact=(%d,%v),\u5E94\u4E3A (2,nil)", deleted, err)
	}
	tr.reaping.Wait()
	if n, err := tr.Count(); err != nil || n != 1 {
		t.Fatalf("\u5220\u9664\u540E Count=(%d,%v),\u5E94\u4E3A (1,nil)", n, err)
	}

	var legacyPath string
	if err := tr.DB().QueryRow(`SELECT path FROM exchanges`).Scan(&legacyPath); err != nil {
		t.Fatal(err)
	}
	if legacyPath == "" {
		t.Fatal("legacy \u884C\u7684 path \u88AB\u6E05\u7A7A\u4E86")
	}
}

// TestDowngradeToOldBinary covers a rollback: a database created with
// auto_vacuum=incremental must stay readable and writable by a build that knows
// nothing about it. auto_vacuum only changes where SQLite tracks free pages, so
// the old binary simply goes back to never returning them.
func TestDowngradeToOldBinary(t *testing.T) {
	dir := t.TempDir()
	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if !tr.incrementalVacuum {
		t.Fatal("\u65B0\u5E93\u5E94\u542F\u7528\u589E\u91CF\u56DE\u6536")
	}
	bulkRecord(tr, "keep.example.com", 5, 100*1024)
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}

	old := openLegacyIndex(t, dir) // \u65E7\u7248\u672C\u4E8C\u8FDB\u5236\u63A5\u7BA1
	defer old.Close()
	var n int
	if err := old.QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&n); err != nil || n != 5 {
		t.Fatalf("\u65E7\u7248\u672C\u8BFB\u5230 (%d,%v),\u5E94\u4E3A (5,nil)", n, err)
	}
	if _, err := old.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES('x',1,'new.example.com','GET','/x','http://x/x',200,'',0,0,'')`); err != nil {
		t.Fatalf("\u65E7\u7248\u672C\u5199\u5165\u5931\u8D25: %v", err)
	}
	if _, err := old.Exec(`DELETE FROM exchanges WHERE host='keep.example.com'`); err != nil {
		t.Fatalf("\u65E7\u7248\u672C\u5220\u9664\u5931\u8D25: %v", err)
	}
}
