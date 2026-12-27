<?php
/**
 * Nuaz Gallery ERP — Standalone Web Installation Wizard
 * Prepared by Vartex Engineering (vartexengg.com)
 *
 * Upload this entire package into a dedicated cPanel directory (e.g. public_html/erp/
 * or erp.yourdomain.com) and visit https://yourdomain.com/erp/install.php
 *
 * SECURITY:
 * - Automatically locks itself by creating install.lock after installation.
 * - Delete install.php after completing setup.
 */

declare(strict_types=1);
session_start();
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');

function h(string $v): string {
    return htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

$lockFile = __DIR__ . '/install.lock';
$schemaFile = __DIR__ . '/schema.sql';

if (is_file($lockFile)) {
    http_response_code(403);
    ?>
    <!doctype html>
    <html lang="en">
    <head>
      <meta charset="utf-8" />
      <meta name="viewport" content="width=device-width,initial-scale=1" />
      <title>ERP Already Installed</title>
      <style>
        body { font-family: system-ui, -apple-system, sans-serif; background: #FAF7F2; color: #1F1F1F; margin: 0; padding: 40px 16px; }
        .card { max-width: 520px; margin: 0 auto; background: #fff; border: 1px solid #DED5C7; border-radius: 4px; padding: 32px; }
        h1 { font-size: 24px; margin: 0 0 12px; }
        p { font-size: 14px; color: #665E57; line-height: 1.6; }
        a.btn { display: inline-block; margin-top: 16px; padding: 10px 18px; background: #6E2B2B; color: #FAF7F2; text-decoration: none; border-radius: 4px; font-size: 13px; font-weight: 600; }
      </style>
    </head>
    <body>
      <div class="card">
        <h1>Nuaz Gallery ERP is already installed</h1>
        <p>The installer is locked because <code>install.lock</code> already exists. For best security, delete <code>install.php</code> from your server using cPanel File Manager.</p>
        <a class="btn" href="./index.html">Open ERP Sign In</a>
      </div>
    </body>
    </html>
    <?php
    exit;
}

if (empty($_SESSION['nuaz_install_csrf'])) {
    $_SESSION['nuaz_install_csrf'] = bin2hex(random_bytes(32));
}
$csrf = $_SESSION['nuaz_install_csrf'];

$checks = [
    'PHP 8.0 or newer' => version_compare(PHP_VERSION, '8.0.0', '>='),
    'PDO MySQL extension' => extension_loaded('pdo_mysql'),
    'JSON extension' => extension_loaded('json'),
    'OpenSSL / random_bytes' => function_exists('random_bytes'),
    'password_hash support' => function_exists('password_hash'),
    'schema.sql present' => is_file($schemaFile),
];
$allChecksPass = !in_array(false, $checks, true);

$errors = [];
$installed = false;
$generatedSyncKey = '';
$configLocationLabel = '';
$form = [
    'db_host' => 'localhost',
    'db_name' => '',
    'db_user' => '',
    'admin_name' => '',
    'admin_email' => '',
];

function split_sql_statements(string $sql): array {
    $lines = preg_split("/\r\n|\n|\r/", $sql) ?: [];
    $clean = [];
    foreach ($lines as $line) {
        $trim = ltrim($line);
        if ($trim === '' || str_starts_with($trim, '--') || str_starts_with($trim, '#')) {
            continue;
        }
        $clean[] = $line;
    }
    $joined = implode("\n", $clean);
    $parts = explode(';', $joined);
    $out = [];
    foreach ($parts as $p) {
        $t = trim($p);
        if ($t !== '') {
            $out[] = $t;
        }
    }
    return $out;
}

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    $providedCsrf = (string)($_POST['csrf'] ?? '');
    if (!hash_equals($csrf, $providedCsrf)) {
        $errors[] = 'Security token expired. Reload this page and try again.';
    }
    if (!$allChecksPass) {
        $errors[] = 'One or more server requirements failed. Check the list below.';
    }

    $form['db_host'] = trim((string)($_POST['db_host'] ?? 'localhost')) ?: 'localhost';
    $form['db_name'] = trim((string)($_POST['db_name'] ?? ''));
    $form['db_user'] = trim((string)($_POST['db_user'] ?? ''));
    $dbPass = (string)($_POST['db_pass'] ?? '');
    $form['admin_name'] = trim((string)($_POST['admin_name'] ?? ''));
    $form['admin_email'] = strtolower(trim((string)($_POST['admin_email'] ?? '')));
    $adminPass = (string)($_POST['admin_pass'] ?? '');
    $adminPassConfirm = (string)($_POST['admin_pass_confirm'] ?? '');

    if ($form['db_name'] === '' || $form['db_user'] === '') {
        $errors[] = 'Enter your MySQL database name and database username.';
    }
    if ($form['admin_name'] === '' || !filter_var($form['admin_email'], FILTER_VALIDATE_EMAIL)) {
        $errors[] = 'Enter a valid Admin full name and email address.';
    }
    if (strlen($adminPass) < 8) {
        $errors[] = 'Admin password must be at least 8 characters long.';
    }
    if ($adminPass !== $adminPassConfirm) {
        $errors[] = 'Admin passwords do not match.';
    }

    if (empty($errors)) {
        try {
            $pdo = new PDO(
                "mysql:host={$form['db_host']};dbname={$form['db_name']};charset=utf8mb4",
                $form['db_user'],
                $dbPass,
                [
                    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                    PDO::ATTR_EMULATE_PREPARES => false,
                ]
            );

            // 1. Import schema.sql
            $sqlRaw = file_get_contents($schemaFile);
            if ($sqlRaw === false) {
                throw new RuntimeException('Could not read schema.sql.');
            }
            foreach (split_sql_statements($sqlRaw) as $stmtSql) {
                $pdo->exec($stmtSql);
            }

            // 2. Create Admin account (only if email does not already exist)
            $checkStmt = $pdo->prepare("SELECT id FROM users WHERE email = ? LIMIT 1");
            $checkStmt->execute([$form['admin_email']]);
            $existing = $checkStmt->fetch();
            $passHash = password_hash($adminPass, PASSWORD_DEFAULT);
            if ($existing) {
                $upd = $pdo->prepare("UPDATE users SET full_name = ?, role = 'Admin', is_active = 1, password_hash = ? WHERE id = ?");
                $upd->execute([$form['admin_name'], $passHash, $existing['id']]);
            } else {
                $uid = 'usr-' . bin2hex(random_bytes(8));
                $ins = $pdo->prepare("INSERT INTO users (id, full_name, email, password_hash, role, is_active) VALUES (?, ?, ?, ?, 'Admin', 1)");
                $ins->execute([$uid, $form['admin_name'], $form['admin_email'], $passHash]);
            }

            // 3. Write nuaz-config.php outside public_html when writable, else protected config/ directory
            $generatedSyncKey = bin2hex(random_bytes(24));
            $configArray = [
                'DB_HOST' => $form['db_host'],
                'DB_NAME' => $form['db_name'],
                'DB_USER' => $form['db_user'],
                'DB_PASS' => $dbPass,
                'ADMIN_KEY' => $generatedSyncKey,
            ];
            $configContent = "<?php\n// Auto-generated by Nuaz Gallery ERP Installer\nreturn " . var_export($configArray, true) . ";\n";

            $outsideCandidates = [];
            foreach ([dirname(__DIR__, 2), dirname(__DIR__, 3), dirname(__DIR__, 4), dirname(__DIR__, 5)] as $candDir) {
                if ($candDir === '' || $candDir === '/') {
                    continue;
                }
                $norm = strtolower(str_replace('\\', '/', $candDir)) . '/';
                if (
                    str_contains($norm, '/public_html/') ||
                    str_contains($norm, '/htdocs/') ||
                    str_contains($norm, '/www/')
                ) {
                    continue;
                }
                $outsideCandidates[] = $candDir . '/nuaz-config.php';
            }
            $savedPath = '';
            foreach ($outsideCandidates as $cand) {
                $dir = dirname($cand);
                if (@is_dir($dir) && @is_writable($dir)) {
                    if (@file_put_contents($cand, $configContent) !== false) {
                        @chmod($cand, 0600);
                        $savedPath = $cand;
                        $configLocationLabel = 'Saved outside web root (' . $cand . ')';
                        break;
                    }
                }
            }
            if ($savedPath === '') {
                $fallbackDir = __DIR__ . '/config';
                if (!is_dir($fallbackDir)) {
                    @mkdir($fallbackDir, 0750, true);
                }
                @file_put_contents($fallbackDir . '/.htaccess', "Order allow,deny\nDeny from all\n");
                $fallbackFile = $fallbackDir . '/nuaz-config.php';
                if (@file_put_contents($fallbackFile, $configContent) === false) {
                    throw new RuntimeException('Could not write nuaz-config.php. Check folder write permissions.');
                }
                @chmod($fallbackFile, 0600);
                $configLocationLabel = 'Saved in protected config/nuaz-config.php (move above public_html if preferred).';
            }

            // 4. Lock installer
            @file_put_contents($lockFile, 'Installed on ' . date('c') . "\n");
            $installed = true;
            unset($_SESSION['nuaz_install_csrf']);
        } catch (Throwable $e) {
            $errors[] = 'Installation failed: ' . $e->getMessage();
        }
    }
}
?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Nuaz Gallery ERP — Installation Wizard</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; background: #FAF7F2; color: #1F1F1F; padding: 36px 16px; }
    .wrap { max-width: 680px; margin: 0 auto; }
    .brand { font-family: Georgia, serif; font-size: 28px; font-weight: 600; margin-bottom: 4px; }
    .sub { font-size: 13px; color: #665E57; margin-bottom: 24px; }
    .card { background: #FFFFFF; border: 1px solid #DED5C7; border-radius: 4px; padding: 28px; margin-bottom: 18px; }
    h2 { font-size: 18px; margin: 0 0 12px; }
    .checks { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 8px; font-size: 12px; }
    .check { padding: 8px 10px; border: 1px solid #E8DFD1; border-radius: 4px; background: #FAF7F2; }
    .ok { color: #1F4B32; font-weight: 600; }
    .fail { color: #A63A3A; font-weight: 600; }
    .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
    @media (max-width: 600px) { .grid { grid-template-columns: 1fr; } }
    label { display: block; font-size: 12px; font-weight: 600; color: #1F1F1F; }
    label span { display: block; margin-bottom: 6px; }
    input { width: 100%; height: 40px; padding: 0 12px; border: 1px solid #DED5C7; border-radius: 4px; background: #FAF7F2; font-size: 13px; color: #1F1F1F; }
    input:focus { outline: none; border-color: #6E2B2B; }
    .err { background: #FAF2F0; border: 1px solid #D9ABA6; color: #7A2323; padding: 12px 14px; border-radius: 4px; font-size: 13px; margin-bottom: 16px; }
    .success { background: #EEF5F0; border: 1px solid #B6D1BF; color: #1F4B32; padding: 14px; border-radius: 4px; font-size: 13px; margin-bottom: 16px; line-height: 1.5; }
    .keybox { font-family: ui-monospace, SFMono-Regular, monospace; background: #1F1F1F; color: #FAF7F2; padding: 12px; border-radius: 4px; font-size: 12px; word-break: break-all; margin: 10px 0; }
    .btn { display: inline-block; height: 42px; line-height: 42px; padding: 0 22px; background: #6E2B2B; color: #FAF7F2; border: none; border-radius: 4px; font-size: 13px; font-weight: 600; cursor: pointer; text-decoration: none; }
    .btn:hover { background: #4F1E1E; }
    .foot { font-size: 12px; color: #665E57; text-align: center; margin-top: 20px; }
    hr { border: 0; border-top: 1px solid #E8DFD1; margin: 22px 0; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="brand">Nuaz Gallery ERP</div>
    <div class="sub">Standalone Installation Wizard · Prepared by Vartex Engineering (vartexengg.com)</div>

    <?php if ($installed): ?>
      <div class="card">
        <h2>Installation Complete</h2>
        <div class="success">
          Your database tables are ready, your primary <strong>Admin</strong> account (<?= h($form['admin_email']) ?>) has been created with a secure password hash, and the installer is now locked.
        </div>
        <p style="font-size:13px;color:#665E57;"><strong>Config status:</strong> <?= h($configLocationLabel) ?></p>
        <p style="font-size:13px;color:#1F1F1F;margin-top:14px;"><strong>Generated Storefront Sync Key (copy now — shown once):</strong></p>
        <div class="keybox"><?= h($generatedSyncKey) ?></div>
        <p style="font-size:12px;color:#665E57;line-height:1.6;">
          Next step: For maximum security, please <strong>delete <code>install.php</code></strong> from cPanel File Manager, then click below to sign in to your ERP.
        </p>
        <a class="btn" href="./index.html">Open ERP Sign In</a>
      </div>
    <?php else: ?>
      <div class="card">
        <h2>Server Requirements</h2>
        <div class="checks">
          <?php foreach ($checks as $label => $ok): ?>
            <div class="check">
              <span class="<?= $ok ? 'ok' : 'fail' ?>"><?= $ok ? 'PASS' : 'FAIL' ?></span> · <?= h($label) ?>
            </div>
          <?php endforeach; ?>
        </div>
      </div>

      <form method="post" class="card">
        <input type="hidden" name="csrf" value="<?= h($csrf) ?>" />

        <?php if (!empty($errors)): ?>
          <div class="err">
            <?php foreach ($errors as $e): ?>
              <div><?= h($e) ?></div>
            <?php endforeach; ?>
          </div>
        <?php endif; ?>

        <h2>1. MySQL Database Connection</h2>
        <div class="grid">
          <label><span>Database Host</span><input type="text" name="db_host" value="<?= h($form['db_host']) ?>" required /></label>
          <label><span>Database Name</span><input type="text" name="db_name" value="<?= h($form['db_name']) ?>" placeholder="cpaneluser_nuaz" required /></label>
          <label><span>Database Username</span><input type="text" name="db_user" value="<?= h($form['db_user']) ?>" placeholder="cpaneluser_dbuser" required /></label>
          <label><span>Database Password</span><input type="password" name="db_pass" placeholder="Your MySQL user password" /></label>
        </div>

        <hr />

        <h2>2. Create Primary Admin Account</h2>
        <div class="grid">
          <label><span>Admin Full Name</span><input type="text" name="admin_name" value="<?= h($form['admin_name']) ?>" placeholder="e.g., Zillullah Reza" required /></label>
          <label><span>Admin Email</span><input type="email" name="admin_email" value="<?= h($form['admin_email']) ?>" placeholder="admin@yourdomain.com" required /></label>
          <label><span>Admin Password (min 8 chars)</span><input type="password" name="admin_pass" minlength="8" required /></label>
          <label><span>Confirm Password</span><input type="password" name="admin_pass_confirm" minlength="8" required /></label>
        </div>

        <div style="margin-top:22px;">
          <button type="submit" class="btn">Install Nuaz Gallery ERP</button>
        </div>
      </form>
    <?php endif; ?>

    <div class="foot">Nuaz Gallery Standalone ERP Package · vartexengg.com</div>
  </div>
</body>
</html>
