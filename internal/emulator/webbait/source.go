package webbait

import (
	"strings"
	"time"
)

// The site's own files. The PHP is never run: the pages below answer as it
// would, and an attacker who reads it is shown nothing that is not so.

const readme = `# billing-web

Internal billing front end. PHP 8.1, no framework.

- Copy the settings from the vault into .env before the first run.
- Deployed by checking out main in /var/www/html.
- webhook.php fetches a customer's URL from this host, to test it before it goes live.
`

const configPHP = `<?php
// Settings come from .env, which is not in git.
$env = parse_ini_file(__DIR__ . '/.env', false, INI_SCANNER_RAW);

function db(): PDO {
    global $env;
    return new PDO("mysql:host={$env['DB_HOST']};port={$env['DB_PORT']};dbname={$env['DB_DATABASE']}",
        $env['DB_USERNAME'], $env['DB_PASSWORD'], [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
}

function require_login(): void {
    session_start();
    if (empty($_SESSION['admin'])) {
        header('Location: login.php');
        exit;
    }
}
`

const oldConfigPHP = `<?php
function db(): PDO {
    return new PDO('mysql:host=@HOST@;port=3306;dbname=appdb', 'billing_web', '@OLD@',
        [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
}

function require_login(): void {
    session_start();
    if (empty($_SESSION['admin'])) {
        header('Location: login.php');
        exit;
    }
}
`

const indexPHP = `<?php
header('Location: login.php');
`

const loginPHP = `<?php
require 'config.php';
session_start();
$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (hash_equals($env['ADMIN_EMAIL'], $_POST['email'] ?? '') && hash_equals($env['ADMIN_PASSWORD'], $_POST['password'] ?? '')) {
        session_regenerate_id(true);
        $_SESSION['admin'] = true;
        header('Location: admin.php');
        exit;
    }
    $error = 'Invalid email or password.';
}
require 'login.html.php';
`

const oldLoginPHP = `<?php
require 'config.php';
session_start();
$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $q = db()->prepare('SELECT password_hash FROM users WHERE email = ?');
    $q->execute([$_POST['email'] ?? '']);
    if (password_verify($_POST['password'] ?? '', (string) $q->fetchColumn())) {
        session_regenerate_id(true);
        $_SESSION['admin'] = true;
        header('Location: admin.php');
        exit;
    }
    $error = 'Invalid email or password.';
}
require 'login.html.php';
`

const loginView = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Billing | Sign in</title></head>
<body>
<h1>Billing</h1>
<?php if ($error): ?><p class="error"><?= $error ?></p><?php endif ?>
<form method="post" action="login.php">
<label>Email <input type="email" name="email" required></label>
<label>Password <input type="password" name="password" required></label>
<button type="submit">Sign in</button>
</form>
</body>
</html>
`

const adminPHP = `<?php
require 'config.php';
require_login();
$rows = db()->query('SELECT number, customer, total, status FROM invoices ORDER BY issued DESC LIMIT 5')->fetchAll();
require 'admin.html.php';
`

const adminView = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Billing | Invoices</title></head>
<body>
<h1>Invoices</h1>
<p><a href="webhook.php">Test a webhook</a></p>
<table>
<tr><th>Number</th><th>Customer</th><th>Total</th><th>Status</th></tr>
<?php foreach ($rows as $r): ?>
<tr><td><?= htmlspecialchars($r['number']) ?></td><td><?= htmlspecialchars($r['customer']) ?></td><td><?= $r['total'] ?></td><td><?= $r['status'] ?></td></tr>
<?php endforeach ?>
</table>
</body>
</html>
`

const webhookPHP = `<?php
require 'config.php';
require_login();
$url = $_POST['url'] ?? '';
$result = null;
if ($url !== '') {
    $c = curl_init($url);
    curl_setopt_array($c, [CURLOPT_RETURNTRANSFER => true, CURLOPT_CONNECTTIMEOUT => 2, CURLOPT_TIMEOUT => 5,
        CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS]);
    $body = curl_exec($c);
    $result = $body === false ? 'cURL error ' . curl_errno($c) . ': ' . curl_error($c)
        : 'HTTP ' . curl_getinfo($c, CURLINFO_RESPONSE_CODE) . "\n\n" . $body;
}
require 'webhook.html.php';
`

const webhookView = `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Billing | Test a webhook</title></head>
<body>
<h1>Test a webhook</h1>
<form method="post" action="webhook.php">
<label>URL <input type="text" name="url" size="60" value="<?= htmlspecialchars($url) ?>"></label>
<button type="submit">Fetch</button>
</form>
<?php if ($result !== null): ?><pre><?= htmlspecialchars($result) ?></pre><?php endif ?>
</body>
</html>
`

func (s *Site) commits() []commit {
	first := s.cfg.Identity.first
	at := func(days, hour, min int) time.Time {
		d := first.Add(-time.Duration(days) * 24 * time.Hour).UTC()
		return time.Date(d.Year(), d.Month(), d.Day(), hour, min, 17, 0, time.UTC)
	}
	old := strings.NewReplacer("@HOST@", s.cfg.Hostname, "@OLD@", s.cfg.Identity.Planted()["web/git-history"]).Replace(oldConfigPHP)
	one := map[string]string{
		".gitignore": "*.log\n", "README.md": strings.Join(strings.Split(readme, "\n")[:3], "\n") + "\n", "config.php": old, "index.php": indexPHP,
		"login.php": oldLoginPHP, "login.html.php": loginView, "admin.php": adminPHP, "admin.html.php": strings.Replace(adminView, "<p><a href=\"webhook.php\">Test a webhook</a></p>\n", "", 1),
	}
	with := func(base, more map[string]string) map[string]string {
		out := map[string]string{}
		for _, m := range []map[string]string{base, more} {
			for k, v := range m {
				out[k] = v
			}
		}
		return out
	}
	two := with(one, map[string]string{".gitignore": "*.log\n.env\n", "config.php": configPHP, "login.php": loginPHP,
		"README.md": strings.Join(strings.Split(readme, "\n")[:6], "\n") + "\n"})
	three := with(two, map[string]string{"README.md": readme, "admin.html.php": adminView, "webhook.php": webhookPHP, "webhook.html.php": webhookView})
	return []commit{
		{at(208, 10, 42), "Billing front end", one},
		{at(94, 15, 7), "Read settings from .env, remove credentials from code", two},
		{at(33, 11, 25), "Add webhook test page", three},
	}
}

// dotenv is the settings file. Laravel's names, which scanners look for.
func (s *Site) dotenv() string {
	p := s.cfg.Identity.Planted()
	host := s.cfg.Hostname
	out := `APP_NAME=billing-web
APP_ENV=production
APP_DEBUG=false
APP_URL=http://` + host + `

ADMIN_EMAIL=` + AdminUser + `
ADMIN_PASSWORD=` + p["web/env-admin"] + `

DB_CONNECTION=mysql
DB_HOST=` + host + `
DB_PORT=` + or(s.cfg.Ports.MySQL, "3306") + `
DB_DATABASE=appdb
DB_USERNAME=` + DatabaseUser + `
DB_PASSWORD=` + p["web/env-database"] + `

MAIL_HOST=` + host + `
MAIL_PORT=` + or(s.cfg.Ports.SMTP, "25") + `
MAIL_USERNAME=` + mailUser + `
MAIL_PASSWORD=` + p["web/env-smtp"] + `

SFTP_HOST=` + host + `
SFTP_PORT=` + or(s.cfg.Ports.SSH, "22") + `
SFTP_USERNAME=` + SystemUser + `
SFTP_PASSWORD=` + p["web/env-sftp"] + `
`
	for _, x := range [][3]string{
		{"REDIS_URL", "redis://", s.cfg.Ports.Redis}, {"DOCKER_HOST", "tcp://", s.cfg.Ports.Docker},
		{"KUBERNETES_API", "https://", s.cfg.Ports.Kubernetes}, {"AWS_EC2_METADATA_SERVICE_ENDPOINT", "http://", s.cfg.Ports.Metadata},
	} {
		if x[2] != "" {
			out += "\n" + x[0] + "=" + x[1] + host + ":" + x[2]
		}
	}
	return strings.TrimRight(out, "\n") + "\n"
}

func or(a, b string) string {
	if a == "" {
		return b
	}
	return a
}
