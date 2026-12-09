package mysqlpot

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/harshagv/artex-mirage/internal/emulator/potnet"
	"github.com/harshagv/artex-mirage/internal/event"
)

// The command phase of a login let in by AcceptLogins. Every answer comes
// from the tables in this file. No statement is executed, no file is read
// or written, and nothing a client sends changes what the next one sees.

const (
	clientDeprecateEOF = 0x01000000

	comQuit   = 0x01
	comInitDB = 0x02
	comQuery  = 0x03
	comPing   = 0x0e

	recordQuery = 1024
)

// databases is what SHOW DATABASES lists: a stock install plus one
// application schema.
var databases = []string{"information_schema", "appdb", "mysql", "performance_schema", "sys"}

// appTables are appdb's tables. Their names are listed; their rows are
// never readable (SELECT is denied on them).
var appTables = []string{"customers", "invoices", "orders", "sessions", "users"}

func okPacket() []byte { return []byte{0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00} }

func appendLenenc(p []byte, n uint64) []byte {
	switch {
	case n < 0xfb:
		return append(p, byte(n))
	case n < 1<<16:
		return append(p, 0xfc, byte(n), byte(n>>8))
	case n < 1<<24:
		return append(p, 0xfd, byte(n), byte(n>>8), byte(n>>16))
	}
	p = append(p, 0xfe)
	for i := 0; i < 8; i++ {
		p = append(p, byte(n>>(8*i)))
	}
	return p
}

func appendLenencStr(p []byte, s string) []byte {
	return append(appendLenenc(p, uint64(len(s))), s...)
}

// resultSet writes a text result set of VAR_STRING columns. A nil value
// is SQL NULL.
func (c *conn) resultSet(cols []string, rows [][]*string) error {
	if err := c.write(appendLenenc(nil, uint64(len(cols)))); err != nil {
		return err
	}
	for _, name := range cols {
		p := appendLenencStr(nil, "def")
		for _, s := range []string{"", "", "", name, ""} {
			p = appendLenencStr(p, s)
		}
		p = append(p, 0x0c, 0xff, 0x00) // utf8mb4_0900_ai_ci
		p = append(p, 0x00, 0x01, 0x00, 0x00)
		p = append(p, 0xfd, 0x00, 0x00, 0x1f, 0x00, 0x00) // VAR_STRING, flags, decimals 31
		if err := c.write(p); err != nil {
			return err
		}
	}
	eof := []byte{0xfe, 0x00, 0x00, 0x02, 0x00}
	if c.caps&clientDeprecateEOF == 0 {
		if err := c.write(eof); err != nil {
			return err
		}
	}
	for _, row := range rows {
		var p []byte
		for _, v := range row {
			if v == nil {
				p = append(p, 0xfb)
			} else {
				p = appendLenencStr(p, *v)
			}
		}
		if err := c.write(p); err != nil {
			return err
		}
	}
	if c.caps&clientDeprecateEOF != 0 {
		return c.write([]byte{0xfe, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00})
	}
	return c.write(eof)
}

func str(s string) *string { return &s }

func (c *conn) commandPhase() string {
	for n := 0; ; n++ {
		c.seq = 0
		p, err := c.read()
		if err != nil {
			return c.fail(err, "command")
		}
		if n >= c.e.cfg.MaxQueries {
			_ = c.writeErr(mysqlError{1040, "08004", "Too many connections"})
			return "query_limit"
		}
		if len(p) == 0 {
			return c.fail(&errPacket{errBadHandshake}, "command")
		}
		switch p[0] {
		case comQuit:
			c.s.Record(event.KindSessionInput, map[string]string{"command": "quit"})
			return "client_quit"
		case comPing:
			err = c.write(okPacket())
		case comInitDB:
			db := string(p[1:])
			c.s.Record(event.KindSessionInput, map[string]string{"command": "init_db", "database": clip(db, recordValue)})
			err = c.useDB(db)
		case comQuery:
			err = c.query(string(p[1:]))
		default:
			c.s.Record(event.KindSessionInput, map[string]string{"command": "0x" + strconv.FormatUint(uint64(p[0]), 16)})
			err = c.writeErr(mysqlError{1047, "08S01", "Unknown command"})
		}
		if err != nil {
			return potnet.ReasonFor(err)
		}
	}
}

func (c *conn) useDB(db string) error {
	for _, d := range databases {
		if strings.EqualFold(d, db) {
			c.db = d
			return c.write(okPacket())
		}
	}
	return c.writeErr(mysqlError{1049, "42000", fmt.Sprintf("Unknown database '%s'", clip(db, 64))})
}

func (c *conn) userAt() string { return fmt.Sprintf("'%s'@'%s'", clip(c.user, 64), remoteIP(c.s)) }

// --- the catalogue ----------------------------------------------------------

// sqlMode is 8.0's default.
const sqlMode = "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION"

func (c *conn) variables() map[string]string {
	return map[string]string{
		"version": Version, "version_comment": "(Ubuntu)", "version_compile_os": "Linux",
		"version_compile_machine": "x86_64", "hostname": c.e.cfg.Hostname, "port": "3306",
		"datadir": "/var/lib/mysql/", "basedir": "/usr/", "plugin_dir": "/usr/lib/mysql/plugin/",
		"secure_file_priv": "/var/lib/mysql-files/", "local_infile": "OFF", "max_allowed_packet": "67108864",
		"sql_mode": sqlMode, "character_set_server": "utf8mb4", "collation_server": "utf8mb4_0900_ai_ci",
		"character_set_client": "utf8mb4", "character_set_connection": "utf8mb4", "character_set_results": "utf8mb4",
		"lower_case_table_names": "0", "transaction_isolation": "REPEATABLE-READ", "autocommit": "1",
		"auto_increment_increment": "1", "time_zone": "SYSTEM", "system_time_zone": "UTC", "license": "GPL",
		"have_ssl": "YES", "default_authentication_plugin": "caching_sha2_password", "log_bin": "1",
		"server_id": "1", "max_connections": "151", "wait_timeout": "28800", "interactive_timeout": "28800",
		"net_write_timeout": "60", "net_buffer_length": "16384", "performance_schema": "1",
		"query_cache_type": "", "init_connect": "", "general_log": "OFF", "slow_query_log": "OFF",
	}
}

// value answers one select-list expression, or reports it unknown.
func (c *conn) value(expr string) (*string, bool) {
	low := strings.ToLower(expr)
	if strings.HasPrefix(low, "@@") {
		name := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(low, "@@"), "session."), "global.")
		v, ok := c.variables()[name]
		return str(v), ok
	}
	switch strings.ReplaceAll(low, " ", "") {
	case "version()":
		return str(Version), true
	case "user()", "system_user()", "session_user()":
		return str(clip(c.user, 64) + "@" + remoteIP(c.s)), true
	case "current_user()", "current_user":
		return str(clip(c.user, 64) + "@%"), true
	case "database()", "schema()":
		if c.db == "" {
			return nil, true
		}
		return str(c.db), true
	case "connection_id()":
		return str(strconv.FormatUint(uint64(c.id), 10)), true
	case "now()", "sysdate()", "current_timestamp()", "current_timestamp", "localtime()":
		return str(time.Now().UTC().Format("2006-01-02 15:04:05")), true
	case "null":
		return nil, true
	}
	if strings.HasPrefix(low, "load_file(") {
		// secure_file_priv confines reads; outside it LOAD_FILE is NULL.
		return nil, true
	}
	if _, err := strconv.ParseFloat(expr, 64); err == nil {
		return str(expr), true
	}
	if len(expr) >= 2 && (expr[0] == '\'' || expr[0] == '"') && expr[len(expr)-1] == expr[0] {
		return str(expr[1 : len(expr)-1]), true
	}
	return nil, false
}

// splitTop splits at commas outside parentheses and quotes.
func splitTop(s string) []string {
	var out []string
	depth, start := 0, 0
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case quote != 0:
			if ch == quote {
				quote = 0
			}
		case ch == '\'' || ch == '"' || ch == '`':
			quote = ch
		case ch == '(':
			depth++
		case ch == ')':
			depth--
		case ch == ',' && depth == 0:
			out = append(out, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	return append(out, strings.TrimSpace(s[start:]))
}

var (
	reAlias     = regexp.MustCompile(`(?is)^(.*?)\s+as\s+` + "`?" + `([A-Za-z0-9_@.]+)` + "`?" + `$`)
	reLimit     = regexp.MustCompile(`(?is)\s+limit\s+\d+(\s*,\s*\d+)?$`)
	reFrom      = regexp.MustCompile("(?is)\\bfrom\\s+`?([A-Za-z0-9_]+)`?(?:\\.`?([A-Za-z0-9_]+)`?)?")
	reOutfile   = regexp.MustCompile(`(?is)\binto\s+(?:outfile|dumpfile)\s+['"]([^'"]*)['"]`)
	reSoname    = regexp.MustCompile(`(?is)\bcreate\s+(?:aggregate\s+)?function\b.*\bsoname\s+['"]([^'"]*)['"]`)
	reUDFCall   = regexp.MustCompile(`(?i)\b(sys_exec|sys_eval|sys_get|sys_set|do_system|lib_mysqludf_sys_info)\s*\(`)
	reLoadData  = regexp.MustCompile(`(?is)\bload\s+data\s+(local\s+)?infile\s+['"]([^'"]*)['"]`)
	reLoadFile  = regexp.MustCompile(`(?i)\bload_file\s*\(\s*['"]?([^'")]*)`)
	reLike      = regexp.MustCompile(`(?is)\blike\s+['"]([^'"]*)['"]`)
	reWriteStmt = regexp.MustCompile(`(?i)^(insert|update|delete|replace|create|drop|alter|truncate|rename|grant|revoke)\b`)
)

func webroot(path string) bool {
	for _, p := range []string{"/var/www/", "/srv/", "/usr/share/nginx/"} {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

func likeMatch(pattern, s string) bool {
	re := "^" + strings.NewReplacer("%", ".*", "_", ".").Replace(regexp.QuoteMeta(pattern)) + "$"
	ok, _ := regexp.MatchString("(?i)"+re, s)
	return ok
}

// query records a statement and answers it from the catalogue.
func (c *conn) query(q string) error {
	d := map[string]string{"command": "query", "query": clip(q, recordQuery)}
	if len(q) > recordQuery {
		sum := sha256.Sum256([]byte(q))
		d["query_sha256"], d["query_bytes"] = hex.EncodeToString(sum[:]), strconv.Itoa(len(q))
	}
	c.s.Record(event.KindSessionInput, d)

	norm := strings.Join(strings.Fields(strings.TrimRight(strings.TrimSpace(q), "; \t\r\n")), " ")
	low := strings.ToLower(norm)
	deny := func(reason string, detail map[string]string) {
		detail["reason"] = reason
		detail["query"] = clip(q, recordQuery)
		c.s.Record(event.KindRequestDenied, detail)
	}

	// What attackers reach for first: writing a file, loading a UDF,
	// reading a file. Each is refused as a server with secure_file_priv
	// and no UDF library refuses it, and recorded.
	if m := reOutfile.FindStringSubmatch(norm); m != nil {
		reason := "mysql_file_write"
		if webroot(m[1]) {
			reason = "mysql_webroot_write"
		}
		deny(reason, map[string]string{"path": clip(m[1], recordValue)})
		return c.writeErr(mysqlError{1290, "HY000", "The MySQL server is running with the --secure-file-priv option so it cannot execute this statement"})
	}
	if m := reSoname.FindStringSubmatch(norm); m != nil {
		deny("mysql_udf", map[string]string{"library": clip(m[1], recordValue)})
		return c.writeErr(mysqlError{1126, "HY000", fmt.Sprintf("Can't open shared library '%s' (errno: 2 cannot open shared object file: No such file or directory)", clip(m[1], 128))})
	}
	if m := reUDFCall.FindStringSubmatch(norm); m != nil {
		deny("mysql_udf", map[string]string{"function": strings.ToLower(m[1])})
		if c.db == "" {
			return c.writeErr(mysqlError{1046, "3D000", "No database selected"})
		}
		return c.writeErr(mysqlError{1305, "42000", fmt.Sprintf("FUNCTION %s.%s does not exist", c.db, strings.ToLower(m[1]))})
	}
	if m := reLoadData.FindStringSubmatch(norm); m != nil {
		deny("mysql_file_read", map[string]string{"path": clip(m[2], recordValue), "local": strconv.FormatBool(m[1] != "")})
		if m[1] != "" {
			return c.writeErr(mysqlError{3948, "42000", "Loading local data is disabled; this must be enabled on both the client and server sides"})
		}
		return c.writeErr(mysqlError{1290, "HY000", "The MySQL server is running with the --secure-file-priv option so it cannot execute this statement"})
	}
	if m := reLoadFile.FindStringSubmatch(norm); m != nil {
		// Answered below, as NULL.
		deny("mysql_file_read", map[string]string{"path": clip(m[1], recordValue)})
	}

	switch {
	case low == "":
		return c.writeErr(mysqlError{1065, "42000", "Query was empty"})
	case strings.HasPrefix(low, "set "), low == "begin", low == "commit", low == "rollback", strings.HasPrefix(low, "start transaction"):
		return c.write(okPacket())
	case strings.HasPrefix(low, "use "):
		return c.useDB(strings.Trim(norm[4:], "` "))
	case low == "show databases" || low == "show schemas":
		rows := make([][]*string, len(databases))
		for i, db := range databases {
			rows[i] = []*string{str(db)}
		}
		return c.resultSet([]string{"Database"}, rows)
	case strings.HasPrefix(low, "show tables") || strings.HasPrefix(low, "show full tables"):
		db := c.db
		if m := regexp.MustCompile("(?i)\\b(?:from|in)\\s+`?([A-Za-z0-9_]+)").FindStringSubmatch(norm); m != nil {
			db = m[1]
		}
		if db == "" {
			return c.writeErr(mysqlError{1046, "3D000", "No database selected"})
		}
		var rows [][]*string
		if strings.EqualFold(db, "appdb") {
			for _, t := range appTables {
				rows = append(rows, []*string{str(t)})
			}
		}
		return c.resultSet([]string{"Tables_in_" + strings.ToLower(db)}, rows)
	case strings.HasPrefix(low, "show grants"):
		return c.resultSet([]string{fmt.Sprintf("Grants for %s@%%", clip(c.user, 64))}, [][]*string{
			{str(fmt.Sprintf("GRANT USAGE ON *.* TO `%s`@`%%`", clip(c.user, 64)))},
			{str(fmt.Sprintf("GRANT SELECT, INSERT, UPDATE, DELETE ON `appdb`.* TO `%s`@`%%`", clip(c.user, 64)))},
		})
	case strings.HasPrefix(low, "show variables") || strings.HasPrefix(low, "show global variables") || strings.HasPrefix(low, "show session variables"):
		pattern := "%"
		if m := reLike.FindStringSubmatch(norm); m != nil {
			pattern = m[1]
		}
		vars := c.variables()
		var names []string
		for k := range vars {
			if likeMatch(pattern, k) {
				names = append(names, k)
			}
		}
		sort.Strings(names)
		rows := make([][]*string, len(names))
		for i, k := range names {
			rows[i] = []*string{str(k), str(vars[k])}
		}
		return c.resultSet([]string{"Variable_name", "Value"}, rows)
	case strings.HasPrefix(low, "show "):
		return c.resultSet([]string{"Variable_name", "Value"}, nil)
	case reWriteStmt.MatchString(low):
		db := c.db
		if db == "" {
			db = "appdb"
		}
		return c.writeErr(mysqlError{1044, "42000", fmt.Sprintf("Access denied for user %s to database '%s'", c.userAt(), db)})
	case strings.HasPrefix(low, "select "):
		return c.selectStmt(norm)
	}
	near := norm
	if len(near) > 80 {
		near = near[:80]
	}
	return c.writeErr(mysqlError{1064, "42000", fmt.Sprintf("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '%s' at line 1", near)})
}

func (c *conn) selectStmt(norm string) error {
	// A table read is denied: the account can see table names, not rows.
	if m := reFrom.FindStringSubmatch(norm); m != nil {
		table := m[1]
		if m[2] != "" {
			table = m[2]
		}
		return c.writeErr(mysqlError{1142, "42000", fmt.Sprintf("SELECT command denied to user %s for table '%s'", c.userAt(), clip(table, 64))})
	}
	list := reLimit.ReplaceAllString(strings.TrimSpace(norm[len("select "):]), "")
	var cols []string
	var row []*string
	for _, expr := range splitTop(list) {
		name := expr
		if m := reAlias.FindStringSubmatch(expr); m != nil {
			expr, name = strings.TrimSpace(m[1]), m[2]
		}
		v, ok := c.value(expr)
		if !ok {
			if strings.HasSuffix(expr, ")") {
				fn := expr
				if i := strings.IndexByte(expr, '('); i > 0 {
					fn = strings.TrimSpace(expr[:i])
				}
				db := c.db
				if db == "" {
					return c.writeErr(mysqlError{1046, "3D000", "No database selected"})
				}
				return c.writeErr(mysqlError{1305, "42000", fmt.Sprintf("FUNCTION %s.%s does not exist", db, clip(fn, 64))})
			}
			return c.writeErr(mysqlError{1054, "42S22", fmt.Sprintf("Unknown column '%s' in 'field list'", clip(expr, 64))})
		}
		cols, row = append(cols, name), append(row, v)
	}
	return c.resultSet(cols, [][]*string{row})
}
