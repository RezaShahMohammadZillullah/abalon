<?php
/**
 * Nuaz Gallery — Live cPanel PHP + MySQL REST API
 * Upload to: /public_html/<your-folder>/api/api.php
 * Requires PHP 8.0+ with PDO_MySQL. Zero paid cloud needed.
 *
 * SECURITY SETUP:
 * Place a file named config.php ONE LEVEL ABOVE public_html (or set server env vars)
 * returning ['DB_HOST' => ..., 'DB_NAME' => ..., 'DB_USER' => ..., 'DB_PASS' => ..., 'ADMIN_KEY' => ...].
 */

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');

// Same-origin CORS only (never wildcard on authenticated endpoints)
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
$host = $_SERVER['HTTP_HOST'] ?? '';
if ($origin && $host) {
    $originHost = parse_url($origin, PHP_URL_HOST);
    $expectedHost = explode(':', $host)[0];
    if ($originHost && strcasecmp($originHost, $expectedHost) === 0) {
        header("Access-Control-Allow-Origin: {$origin}");
        header('Vary: Origin');
    }
}
header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, X-Admin-Key, Authorization');

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'OPTIONS') {
    http_response_code(204);
    exit;
}

// Prefer config stored outside public_html; fall back to protected local config directory.
$cfg = [];
foreach ([
    dirname(__DIR__, 2) . '/nuaz-config.php',
    dirname(__DIR__, 3) . '/nuaz-config.php',
    dirname(__DIR__, 4) . '/nuaz-config.php',
    dirname(__DIR__, 5) . '/nuaz-config.php',
    dirname(__DIR__, 1) . '/config/nuaz-config.php',
] as $candidatePath) {
    if (@is_file($candidatePath)) {
        $loaded = require $candidatePath;
        if (is_array($loaded)) {
            $cfg = $loaded;
            break;
        }
    }
}

$DB_HOST = $cfg['DB_HOST'] ?? getenv('DB_HOST') ?: 'localhost';
$DB_NAME = $cfg['DB_NAME'] ?? getenv('DB_NAME') ?: 'yourcpanel_nuazgallery';
$DB_USER = $cfg['DB_USER'] ?? getenv('DB_USER') ?: 'yourcpanel_dbuser';
$DB_PASS = $cfg['DB_PASS'] ?? getenv('DB_PASS') ?: '';
$ADMIN_KEY = $cfg['ADMIN_KEY'] ?? getenv('NUAZ_ADMIN_KEY') ?: '';

// Optional live merchant gateway, courier API & SMS credentials (kept strictly server-side in nuaz-config.php)
$BKASH_APP_KEY = (string)($cfg['BKASH_APP_KEY'] ?? getenv('BKASH_APP_KEY') ?: '');
$BKASH_APP_SECRET = (string)($cfg['BKASH_APP_SECRET'] ?? getenv('BKASH_APP_SECRET') ?: '');
$NAGAD_MERCHANT_ID = (string)($cfg['NAGAD_MERCHANT_ID'] ?? getenv('NAGAD_MERCHANT_ID') ?: '');
$NAGAD_PRIVATE_KEY = (string)($cfg['NAGAD_PRIVATE_KEY'] ?? getenv('NAGAD_PRIVATE_KEY') ?: '');
$SSLCZ_STORE_ID = (string)($cfg['SSLCZ_STORE_ID'] ?? getenv('SSLCZ_STORE_ID') ?: '');
$SSLCZ_STORE_PASS = (string)($cfg['SSLCZ_STORE_PASS'] ?? getenv('SSLCZ_STORE_PASS') ?: '');
$SSLCZ_SANDBOX = !empty($cfg['SSLCZ_SANDBOX']) || getenv('SSLCZ_SANDBOX') === '1';
$STEADFAST_API_KEY = (string)($cfg['STEADFAST_API_KEY'] ?? getenv('STEADFAST_API_KEY') ?: '');
$STEADFAST_SECRET_KEY = (string)($cfg['STEADFAST_SECRET_KEY'] ?? getenv('STEADFAST_SECRET_KEY') ?: '');
$PATHAO_STORE_ID = (int)($cfg['PATHAO_STORE_ID'] ?? getenv('PATHAO_STORE_ID') ?: 0);
$PATHAO_ACCESS_TOKEN = (string)($cfg['PATHAO_ACCESS_TOKEN'] ?? getenv('PATHAO_ACCESS_TOKEN') ?: '');
$REDX_API_TOKEN = (string)($cfg['REDX_API_TOKEN'] ?? getenv('REDX_API_TOKEN') ?: '');
$SMS_API_KEY = (string)($cfg['SMS_API_KEY'] ?? getenv('SMS_API_KEY') ?: '');
$SMS_ENDPOINT = (string)($cfg['SMS_ENDPOINT'] ?? getenv('SMS_ENDPOINT') ?: '');
$GATEWAY_WEBHOOK_SECRET = (string)($cfg['GATEWAY_WEBHOOK_SECRET'] ?? getenv('GATEWAY_WEBHOOK_SECRET') ?: '');

function json_out(array $payload, int $status = 200): void {
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_UNICODE);
    exit;
}

function sanitize_http_url(?string $raw): ?string {
    if (!$raw) return null;
    $trimmed = trim($raw);
    if ($trimmed === '') return null;
    $valid = filter_var($trimmed, FILTER_VALIDATE_URL);
    if (!$valid) return null;
    $scheme = strtolower(parse_url($valid, PHP_URL_SCHEME) ?? '');
    return ($scheme === 'https' || $scheme === 'http') ? $valid : null;
}

function get_bearer_token(): string {
    $hdr = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
    if ($hdr === '' && function_exists('getallheaders')) {
        foreach (getallheaders() as $k => $v) {
            if (strcasecmp($k, 'Authorization') === 0) {
                $hdr = (string)$v;
                break;
            }
        }
    }
    if (preg_match('/^\s*Bearer\s+([A-Za-z0-9\-._~+\/=]+)\s*$/', $hdr, $m)) {
        return $m[1];
    }
    return '';
}

function get_session_user(PDO $pdo): ?array {
    $token = get_bearer_token();
    if ($token === '') return null;
    try {
        $tokenHash = hash('sha256', $token);
        $stmt = $pdo->prepare("
            SELECT u.id, u.full_name, u.email, u.role, u.is_active, u.last_login_at, u.created_at
            FROM erp_sessions s
            INNER JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ? AND s.expires_at > NOW() AND u.is_active = 1
            LIMIT 1
        ");
        $stmt->execute([$tokenHash]);
        $row = $stmt->fetch();
        if (!$row) return null;
        return [
            'id' => $row['id'],
            'fullName' => $row['full_name'],
            'email' => $row['email'],
            'role' => $row['role'],
            'isActive' => (bool)$row['is_active'],
            'lastLoginAt' => $row['last_login_at'] ?: null,
            'createdAt' => $row['created_at'],
        ];
    } catch (Throwable $e) {
        return null;
    }
}

function issue_session(PDO $pdo, string $userId, string $role): string {
    $pdo->exec("DELETE FROM erp_sessions WHERE expires_at <= NOW()");
    $token = bin2hex(random_bytes(32));
    $hash = hash('sha256', $token);
    $expiresAt = date('Y-m-d H:i:s', time() + 12 * 3600);
    $stmt = $pdo->prepare("INSERT INTO erp_sessions (token_hash, user_id, role, expires_at) VALUES (?, ?, ?, ?)");
    $stmt->execute([$hash, $userId, $role, $expiresAt]);
    return $token;
}

function require_admin(string $configuredKey, ?array $sessionUser = null): void {
    if ($sessionUser && $sessionUser['role'] === 'Admin') {
        return;
    }
    if ($configuredKey !== '') {
        $provided = $_SERVER['HTTP_X_ADMIN_KEY'] ?? '';
        if (hash_equals($configuredKey, $provided)) {
            return;
        }
    }
    json_out(['error' => 'Unauthorized: Admin sign-in or valid Admin Sync Key required.'], 401);
}

function require_roles(string $configuredKey, ?array $sessionUser, array $allowedRoles): void {
    if ($sessionUser && in_array($sessionUser['role'], $allowedRoles, true)) {
        return;
    }
    if ($configuredKey !== '') {
        $provided = $_SERVER['HTTP_X_ADMIN_KEY'] ?? '';
        if (hash_equals($configuredKey, $provided)) {
            return;
        }
    }
    json_out(['error' => 'Forbidden: insufficient role permissions for this action.'], 403);
}

try {
    $pdo = new PDO(
        "mysql:host={$DB_HOST};dbname={$DB_NAME};charset=utf8mb4",
        $DB_USER,
        $DB_PASS,
        [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]
    );
} catch (PDOException $e) {
    if (($_GET['action'] ?? '') === 'health') {
        json_out(['ok' => false, 'dbConnected' => false, 'error' => 'Database connection failed. Check DB credentials in nuaz-config.php.'], 500);
    }
    json_out(['error' => 'Database connection failed'], 500);
}

$action = $_GET['action'] ?? '';
$body = json_decode(file_get_contents('php://input') ?: '{}', true);
if (!is_array($body)) $body = [];

$sessionUser = get_session_user($pdo);
$isKeyAdmin = ($ADMIN_KEY !== '' && hash_equals($ADMIN_KEY, $_SERVER['HTTP_X_ADMIN_KEY'] ?? ''));
$isAdminRequest = $isKeyAdmin || ($sessionUser !== null && $sessionUser['role'] === 'Admin');
$isStaffRequest = $isKeyAdmin || ($sessionUser !== null);

function load_products_with_variants(PDO $pdo): array {
    $productsRows = $pdo->query("SELECT * FROM products ORDER BY created_at DESC")->fetchAll();
    $variantsRows = $pdo->query("SELECT * FROM product_variants ORDER BY sku ASC")->fetchAll();
    $grouped = [];
    foreach ($variantsRows as $v) {
        $grouped[$v['product_id']][] = [
            'id' => $v['id'],
            'sku' => $v['sku'],
            'label' => $v['label'],
            'size' => $v['size_name'] ?: null,
            'colorOrShade' => $v['color_or_shade'],
            'swatchHex' => $v['swatch_hex'] ?: null,
            'stock' => (int)$v['stock_qty'],
            'lowStockThreshold' => (int)$v['low_stock_threshold'],
            'initialStock' => $v['initial_stock'] !== null ? (int)$v['initial_stock'] : null,
            'dailySalesRate' => (float)$v['daily_sales_rate'],
            'leadTimeDays' => (int)$v['lead_time_days'],
            'safetyStock' => (int)$v['safety_stock'],
            'supplierRoute' => $v['supplier_route'] ?: null,
            'costPrice' => (float)$v['cost_price'],
            'price' => (float)$v['selling_price'],
            'batchCode' => $v['batch_code'] ?: null,
        ];
    }
    $out = [];
    foreach ($productsRows as $p) {
        $collections = $p['collection_tags'] ? array_values(array_filter(explode(',', $p['collection_tags']))) : [];
        $concerns = $p['concern_tags'] ? array_values(array_filter(explode('|', $p['concern_tags']))) : [];
        $out[] = [
            'id' => $p['id'],
            'name' => $p['name'],
            'slug' => $p['slug'],
            'audience' => $p['audience'] ?: 'women',
            'category' => $p['category_id'],
            'subcategory' => $p['subcategory'] ?: null,
            'collections' => $collections,
            'concerns' => $concerns,
            'originalPrice' => $p['original_price'] !== null ? (float)$p['original_price'] : null,
            'sizeChartType' => $p['size_chart_type'] ?: null,
            'description' => $p['description'] ?? '',
            'fabricOrMaterial' => $p['fabric_or_material'] ?? '',
            'includes' => $p['includes_text'] ?: null,
            'fitAndSizeNote' => $p['fit_note'] ?: null,
            'careInstructions' => $p['care_note'] ?: null,
            'deliveryEstimate' => $p['delivery_estimate'] ?: null,
            'image' => $p['image_url'] ?? '',
            'featured' => (bool)$p['is_featured'],
            'tag' => $p['badge_text'] ?: null,
            'variants' => $grouped[$p['id']] ?? [],
            'createdAt' => $p['created_at'],
        ];
    }
    return $out;
}

function load_settings(PDO $pdo): array {
    $rows = $pdo->query("SELECT setting_key, setting_value FROM store_settings")->fetchAll();
    $settings = [];
    foreach ($rows as $row) {
        $val = $row['setting_value'];
        if (in_array($row['setting_key'], ['insideDhakaFee', 'outsideDhakaFee', 'freeDeliveryThreshold'], true)) {
            $settings[$row['setting_key']] = (float)$val;
        } else {
            $settings[$row['setting_key']] = $val;
        }
    }
    return $settings;
}

switch ($action) {
    case 'health':
        $pdo->query('SELECT 1');
        json_out(['ok' => true, 'dbConnected' => true, 'service' => 'Nuaz Gallery Live API']);
        break;

    case 'products':
        json_out(['products' => load_products_with_variants($pdo)]);
        break;

    case 'state':
        $response = [
            'ok' => true,
            'products' => load_products_with_variants($pdo),
            'settings' => load_settings($pdo),
        ];
        // Only expose customer orders when authenticated as active ERP staff or Admin Sync Key
        if ($isStaffRequest) {
            $orderRows = $pdo->query("SELECT * FROM orders ORDER BY created_at DESC LIMIT 200")->fetchAll();
            $itemRows = $pdo->query("SELECT * FROM order_items")->fetchAll();
            $itemsByOrder = [];
            foreach ($itemRows as $it) {
                $itemsByOrder[$it['order_id']][] = [
                    'productId' => $it['product_id'],
                    'variantId' => $it['variant_id'],
                    'name' => $it['product_name'],
                    'category' => 'garments',
                    'variantLabel' => $it['variant_label'],
                    'sku' => $it['sku'],
                    'image' => '',
                    'unitPrice' => (float)$it['unit_price'],
                    'unitCost' => (float)$it['unit_cost'],
                    'quantity' => (int)$it['quantity'],
                ];
            }
            $orders = [];
            foreach ($orderRows as $o) {
                $courier = null;
                if (!empty($o['courier_provider'])) {
                    $courier = [
                        'provider' => $o['courier_provider'],
                        'trackingId' => $o['courier_tracking_id'] ?? '',
                        'trackingUrl' => $o['courier_tracking_url'] ?: null,
                        'bookedAt' => $o['courier_booked_at'] ?: $o['created_at'],
                    ];
                }
                $orders[] = [
                    'id' => $o['id'],
                    'orderNumber' => $o['order_number'],
                    'channel' => $o['channel'],
                    'customerName' => $o['customer_name'],
                    'customerPhone' => $o['customer_phone'],
                    'customerEmail' => $o['customer_email'] ?: null,
                    'deliveryZone' => $o['delivery_zone'],
                    'address' => $o['address'],
                    'items' => $itemsByOrder[$o['id']] ?? [],
                    'subtotal' => (float)$o['subtotal'],
                    'discount' => (float)$o['discount'],
                    'deliveryFee' => (float)$o['delivery_fee'],
                    'total' => (float)$o['total'],
                    'totalCost' => (float)$o['total_cost'],
                    'paymentMethod' => $o['payment_method'],
                    'paymentRef' => $o['payment_ref'] ?: null,
                    'status' => $o['status'],
                    'courier' => $courier,
                    'note' => $o['order_note'] ?: null,
                    'createdAt' => $o['created_at'],
                ];
            }
            $response['orders'] = $orders;
        }
        json_out($response);
        break;

    case 'sync_state':
        require_admin($ADMIN_KEY, $sessionUser);
        $products = $body['products'] ?? [];
        $settings = $body['settings'] ?? [];
        if (!is_array($products)) {
            json_out(['error' => 'Invalid products payload'], 400);
        }

        $pdo->beginTransaction();
        try {
            $prodStmt = $pdo->prepare("
                INSERT INTO products (
                    id, category_id, audience, name, slug, subcategory,
                    collection_tags, concern_tags, original_price, size_chart_type,
                    description, fabric_or_material, includes_text, fit_note,
                    care_note, delivery_estimate, image_url, is_featured, badge_text
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON DUPLICATE KEY UPDATE
                    category_id = VALUES(category_id),
                    audience = VALUES(audience),
                    name = VALUES(name),
                    subcategory = VALUES(subcategory),
                    collection_tags = VALUES(collection_tags),
                    concern_tags = VALUES(concern_tags),
                    original_price = VALUES(original_price),
                    size_chart_type = VALUES(size_chart_type),
                    description = VALUES(description),
                    fabric_or_material = VALUES(fabric_or_material),
                    includes_text = VALUES(includes_text),
                    fit_note = VALUES(fit_note),
                    care_note = VALUES(care_note),
                    delivery_estimate = VALUES(delivery_estimate),
                    image_url = VALUES(image_url),
                    is_featured = VALUES(is_featured),
                    badge_text = VALUES(badge_text)
            ");
            $varStmt = $pdo->prepare("
                INSERT INTO product_variants (
                    id, product_id, sku, label, size_name, color_or_shade, swatch_hex,
                    stock_qty, low_stock_threshold, initial_stock, daily_sales_rate,
                    lead_time_days, safety_stock, supplier_route, cost_price, selling_price, batch_code
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON DUPLICATE KEY UPDATE
                    label = VALUES(label),
                    size_name = VALUES(size_name),
                    color_or_shade = VALUES(color_or_shade),
                    swatch_hex = VALUES(swatch_hex),
                    stock_qty = VALUES(stock_qty),
                    low_stock_threshold = VALUES(low_stock_threshold),
                    initial_stock = VALUES(initial_stock),
                    daily_sales_rate = VALUES(daily_sales_rate),
                    lead_time_days = VALUES(lead_time_days),
                    safety_stock = VALUES(safety_stock),
                    supplier_route = VALUES(supplier_route),
                    cost_price = VALUES(cost_price),
                    selling_price = VALUES(selling_price),
                    batch_code = VALUES(batch_code)
            ");

            $keptProductIds = [];
            foreach ($products as $p) {
                $pid = substr((string)($p['id'] ?? ''), 0, 64);
                if ($pid === '') continue;
                $keptProductIds[] = $pid;
                $slug = substr((string)($p['slug'] ?? $pid), 0, 220);
                $collections = is_array($p['collections'] ?? null) ? implode(',', $p['collections']) : null;
                $concerns = is_array($p['concerns'] ?? null) ? implode('|', $p['concerns']) : null;

                $prodStmt->execute([
                    $pid,
                    (string)($p['category'] ?? 'garments'),
                    ($p['audience'] ?? 'women') === 'kids' ? 'kids' : 'women',
                    (string)($p['name'] ?? ''),
                    $slug,
                    $p['subcategory'] ?? null,
                    $collections,
                    $concerns,
                    isset($p['originalPrice']) && $p['originalPrice'] !== null ? (float)$p['originalPrice'] : null,
                    $p['sizeChartType'] ?? null,
                    (string)($p['description'] ?? ''),
                    (string)($p['fabricOrMaterial'] ?? ''),
                    $p['includes'] ?? null,
                    $p['fitAndSizeNote'] ?? null,
                    $p['careInstructions'] ?? null,
                    $p['deliveryEstimate'] ?? null,
                    (string)($p['image'] ?? ''),
                    !empty($p['featured']) ? 1 : 0,
                    $p['tag'] ?? null,
                ]);

                foreach (($p['variants'] ?? []) as $v) {
                    $varStmt->execute([
                        substr((string)($v['id'] ?? ''), 0, 64),
                        $pid,
                        substr((string)($v['sku'] ?? ''), 0, 80),
                        (string)($v['label'] ?? 'Standard'),
                        $v['size'] ?? null,
                        (string)($v['colorOrShade'] ?? 'Default'),
                        $v['swatchHex'] ?? null,
                        max(0, (int)($v['stock'] ?? 0)),
                        max(1, (int)($v['lowStockThreshold'] ?? 3)),
                        isset($v['initialStock']) ? (int)$v['initialStock'] : null,
                        max(0.1, (float)($v['dailySalesRate'] ?? 0.5)),
                        max(1, (int)($v['leadTimeDays'] ?? 3)),
                        max(0, (int)($v['safetyStock'] ?? 1)),
                        $v['supplierRoute'] ?? null,
                        max(0, (float)($v['costPrice'] ?? 0)),
                        max(0, (float)($v['price'] ?? 0)),
                        $v['batchCode'] ?? null,
                    ]);
                }
            }

            if (is_array($settings)) {
                $setStmt = $pdo->prepare("
                    INSERT INTO store_settings (setting_key, setting_value)
                    VALUES (?, ?)
                    ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)
                ");
                foreach ($settings as $k => $val) {
                    if ($val === null || is_array($val) || is_object($val)) continue;
                    $setStmt->execute([substr((string)$k, 0, 80), (string)$val]);
                }
            }

            $pdo->commit();
            json_out(['ok' => true, 'message' => 'Synced ' . count($keptProductIds) . ' products and settings to live MySQL.']);
        } catch (Throwable $e) {
            $pdo->rollBack();
            json_out(['error' => 'Failed to sync state to database.'], 500);
        }
        break;

    case 'create_order':
        $items = $body['items'] ?? [];
        if (!is_array($items) || count($items) === 0 || empty($body['customerPhone'])) {
            json_out(['error' => 'Invalid order payload'], 400);
        }
        $pdo->beginTransaction();
        try {
            $orderId = substr((string)($body['id'] ?? ('ord-' . bin2hex(random_bytes(5)))), 0, 64);
            $orderNumber = substr((string)($body['orderNumber'] ?? ('NG-' . date('ymd') . '-' . random_int(100, 999))), 0, 40);

            $varLookup = $pdo->prepare("SELECT selling_price, cost_price FROM product_variants WHERE id = ?");
            $computedSubtotal = 0;
            $computedCost = 0;
            $normalizedItems = [];
            foreach ($items as $item) {
                $qty = max(1, (int)($item['quantity'] ?? 1));
                $vid = (string)($item['variantId'] ?? '');
                $varLookup->execute([$vid]);
                $dbVar = $varLookup->fetch();
                $unitPrice = $dbVar ? (float)$dbVar['selling_price'] : max(0, (float)($item['unitPrice'] ?? 0));
                $unitCost = $dbVar ? (float)$dbVar['cost_price'] : max(0, (float)($item['unitCost'] ?? 0));
                $computedSubtotal += $unitPrice * $qty;
                $computedCost += $unitCost * $qty;
                $normalizedItems[] = [
                    'productId' => (string)($item['productId'] ?? ''),
                    'variantId' => $vid,
                    'sku' => (string)($item['sku'] ?? ''),
                    'name' => (string)($item['name'] ?? ''),
                    'variantLabel' => (string)($item['variantLabel'] ?? ''),
                    'qty' => $qty,
                    'unitPrice' => $unitPrice,
                    'unitCost' => $unitCost,
                ];
            }
            $discount = max(0, (float)($body['discount'] ?? 0));
            $deliveryFee = max(0, (float)($body['deliveryFee'] ?? 0));
            $computedTotal = max(0, $computedSubtotal - $discount + $deliveryFee);

            $stmt = $pdo->prepare("
                INSERT INTO orders (id, order_number, channel, customer_name, customer_phone,
                    delivery_zone, address, subtotal, discount, delivery_fee, total,
                    total_cost, payment_method, payment_ref, status, order_note)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Pending', ?)
            ");
            $stmt->execute([
                $orderId,
                $orderNumber,
                ($body['channel'] ?? 'Online') === 'Counter POS' ? 'Counter POS' : 'Online',
                substr((string)($body['customerName'] ?? ''), 0, 160),
                substr((string)($body['customerPhone'] ?? ''), 0, 30),
                (string)($body['deliveryZone'] ?? 'Inside Dhaka'),
                (string)($body['address'] ?? ''),
                $computedSubtotal,
                $discount,
                $deliveryFee,
                $computedTotal,
                $computedCost,
                (string)($body['paymentMethod'] ?? 'COD'),
                $body['paymentRef'] ?? null,
                $body['note'] ?? null,
            ]);

            $itemStmt = $pdo->prepare("
                INSERT INTO order_items (order_id, product_id, variant_id, sku, product_name,
                    variant_label, quantity, unit_price, unit_cost)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ");
            $stockStmt = $pdo->prepare("
                UPDATE product_variants SET stock_qty = GREATEST(0, stock_qty - ?)
                WHERE id = ?
            ");
            foreach ($normalizedItems as $it) {
                $itemStmt->execute([
                    $orderId, $it['productId'], $it['variantId'], $it['sku'],
                    $it['name'], $it['variantLabel'], $it['qty'],
                    $it['unitPrice'], $it['unitCost'],
                ]);
                $stockStmt->execute([$it['qty'], $it['variantId']]);
            }

            $pdo->commit();
            json_out(['ok' => true, 'orderId' => $orderId, 'orderNumber' => $orderNumber, 'total' => $computedTotal]);
        } catch (Throwable $e) {
            $pdo->rollBack();
            json_out(['error' => 'Could not save order'], 500);
        }
        break;

    case 'update_order_courier':
        require_roles($ADMIN_KEY, $sessionUser, ['Admin', 'Manager']);
        $orderId = (string)($body['orderId'] ?? '');
        $status = (string)($body['status'] ?? 'Confirmed');
        $courier = is_array($body['courier'] ?? null) ? $body['courier'] : null;
        if ($orderId === '') {
            json_out(['error' => 'Missing orderId'], 400);
        }
        $allowedStatuses = ['Pending', 'Confirmed', 'Packed', 'Shipped', 'In Transit', 'Delivered', 'Returned', 'Cancelled'];
        if (!in_array($status, $allowedStatuses, true)) {
            $status = 'Confirmed';
        }
        $provider = $courier ? substr((string)($courier['provider'] ?? ''), 0, 40) : null;
        $trackingId = $courier ? substr((string)($courier['trackingId'] ?? ''), 0, 120) : null;
        $trackingUrl = $courier ? sanitize_http_url($courier['trackingUrl'] ?? null) : null;

        $stmt = $pdo->prepare("
            UPDATE orders
            SET status = ?, courier_provider = ?, courier_tracking_id = ?, courier_tracking_url = ?, courier_booked_at = ?
            WHERE id = ?
        ");
        $stmt->execute([
            $status,
            $provider ?: null,
            $trackingId ?: null,
            $trackingUrl,
            $courier ? date('Y-m-d H:i:s') : null,
            $orderId,
        ]);
        json_out(['ok' => true]);
        break;

    case 'capture_incomplete':
        $phone = substr((string)($body['customerPhone'] ?? ''), 0, 30);
        if ($phone === '') {
            json_out(['error' => 'Phone required'], 400);
        }
        $id = 'inc-' . hash('sha256', preg_replace('/\D+/', '', $phone));
        $id = substr($id, 0, 64);
        $stmt = $pdo->prepare("
            INSERT INTO incomplete_orders (id, customer_name, customer_phone, delivery_zone, address, items_json, estimated_total)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON DUPLICATE KEY UPDATE
                customer_name = VALUES(customer_name),
                address = VALUES(address),
                items_json = VALUES(items_json),
                estimated_total = VALUES(estimated_total),
                recovery_status = 'Open'
        ");
        $stmt->execute([
            $id,
            substr((string)($body['customerName'] ?? ''), 0, 160),
            $phone,
            ($body['deliveryZone'] ?? 'Inside Dhaka') === 'Outside Dhaka' ? 'Outside Dhaka' : 'Inside Dhaka',
            (string)($body['address'] ?? ''),
            json_encode($body['items'] ?? [], JSON_UNESCAPED_UNICODE),
            max(0, (float)($body['estimatedTotal'] ?? 0)),
        ]);
        json_out(['ok' => true, 'id' => $id]);
        break;

    case 'auth_status':
        $count = (int)$pdo->query("SELECT COUNT(*) FROM users")->fetchColumn();
        json_out([
            'ok' => true,
            'mode' => 'mysql',
            'needsSetup' => ($count === 0),
        ]);
        break;

    case 'auth_setup':
        $existingCount = (int)$pdo->query("SELECT COUNT(*) FROM users")->fetchColumn();
        if ($existingCount > 0) {
            json_out(['error' => 'Initial Admin account is already configured. Please sign in.'], 409);
        }
        $fullName = trim(substr((string)($body['fullName'] ?? ''), 0, 120));
        $email = strtolower(trim(substr((string)($body['email'] ?? ''), 0, 160)));
        $password = (string)($body['password'] ?? '');
        if ($fullName === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            json_out(['error' => 'Enter a valid name and email address.'], 400);
        }
        if (strlen($password) < 8) {
            json_out(['error' => 'Password must be at least 8 characters long.'], 400);
        }
        $uid = 'usr-' . bin2hex(random_bytes(8));
        $hash = password_hash($password, PASSWORD_DEFAULT);
        $stmt = $pdo->prepare("
            INSERT INTO users (id, full_name, email, password_hash, role, is_active, last_login_at)
            VALUES (?, ?, ?, ?, 'Admin', 1, NOW())
        ");
        $stmt->execute([$uid, $fullName, $email, $hash]);
        $token = issue_session($pdo, $uid, 'Admin');
        json_out([
            'ok' => true,
            'token' => $token,
            'user' => [
                'id' => $uid,
                'fullName' => $fullName,
                'email' => $email,
                'role' => 'Admin',
                'isActive' => true,
                'createdAt' => date('c'),
            ],
        ]);
        break;

    case 'auth_login':
        $role = (string)($body['role'] ?? 'Admin');
        $email = strtolower(trim((string)($body['email'] ?? '')));
        $password = (string)($body['password'] ?? '');
        $allowedRoles = ['Admin', 'Manager', 'Cashier'];
        if (!in_array($role, $allowedRoles, true) || $password === '') {
            json_out(['error' => 'Select a valid role and enter your password.'], 400);
        }
        if ($email !== '') {
            $stmt = $pdo->prepare("SELECT * FROM users WHERE role = ? AND email = ? AND is_active = 1 LIMIT 5");
            $stmt->execute([$role, $email]);
        } else {
            $stmt = $pdo->prepare("SELECT * FROM users WHERE role = ? AND is_active = 1 ORDER BY created_at ASC LIMIT 20");
            $stmt->execute([$role]);
        }
        $candidates = $stmt->fetchAll();
        $matched = null;
        foreach ($candidates as $row) {
            if (password_verify($password, (string)$row['password_hash'])) {
                $matched = $row;
                break;
            }
        }
        if (!$matched) {
            usleep(200000);
            json_out(['error' => 'Invalid role, email, or password.'], 401);
        }
        $upd = $pdo->prepare("UPDATE users SET last_login_at = NOW() WHERE id = ?");
        $upd->execute([$matched['id']]);
        $token = issue_session($pdo, (string)$matched['id'], (string)$matched['role']);
        json_out([
            'ok' => true,
            'token' => $token,
            'user' => [
                'id' => $matched['id'],
                'fullName' => $matched['full_name'],
                'email' => $matched['email'],
                'role' => $matched['role'],
                'isActive' => (bool)$matched['is_active'],
                'lastLoginAt' => date('c'),
                'createdAt' => $matched['created_at'],
            ],
        ]);
        break;

    case 'auth_logout':
        $token = get_bearer_token();
        if ($token !== '') {
            $stmt = $pdo->prepare("DELETE FROM erp_sessions WHERE token_hash = ?");
            $stmt->execute([hash('sha256', $token)]);
        }
        json_out(['ok' => true]);
        break;

    case 'auth_me':
        if (!$sessionUser) {
            json_out(['error' => 'Not signed in'], 401);
        }
        json_out(['ok' => true, 'user' => $sessionUser]);
        break;

    case 'users_list':
        require_admin($ADMIN_KEY, $sessionUser);
        $rows = $pdo->query("
            SELECT id, full_name, email, role, is_active, last_login_at, created_at
            FROM users
            ORDER BY FIELD(role, 'Admin', 'Manager', 'Cashier'), full_name ASC
        ")->fetchAll();
        $users = array_map(fn($r) => [
            'id' => $r['id'],
            'fullName' => $r['full_name'],
            'email' => $r['email'],
            'role' => $r['role'],
            'isActive' => (bool)$r['is_active'],
            'lastLoginAt' => $r['last_login_at'] ?: null,
            'createdAt' => $r['created_at'],
        ], $rows);
        json_out(['ok' => true, 'users' => $users]);
        break;

    case 'users_save':
        require_admin($ADMIN_KEY, $sessionUser);
        $id = trim(substr((string)($body['id'] ?? ''), 0, 64));
        $fullName = trim(substr((string)($body['fullName'] ?? ''), 0, 120));
        $email = strtolower(trim(substr((string)($body['email'] ?? ''), 0, 160)));
        $role = (string)($body['role'] ?? 'Cashier');
        $isActive = !isset($body['isActive']) || (bool)$body['isActive'];
        $password = (string)($body['password'] ?? '');
        if (!in_array($role, ['Admin', 'Manager', 'Cashier'], true)) {
            json_out(['error' => 'Invalid staff role.'], 400);
        }
        if ($fullName === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            json_out(['error' => 'Valid full name and email are required.'], 400);
        }
        if ($id === '') {
            if (strlen($password) < 8) {
                json_out(['error' => 'New staff password must be at least 8 characters.'], 400);
            }
            $id = 'usr-' . bin2hex(random_bytes(8));
            $hash = password_hash($password, PASSWORD_DEFAULT);
            try {
                $stmt = $pdo->prepare("INSERT INTO users (id, full_name, email, password_hash, role, is_active) VALUES (?, ?, ?, ?, ?, ?)");
                $stmt->execute([$id, $fullName, $email, $hash, $role, $isActive ? 1 : 0]);
            } catch (PDOException $e) {
                json_out(['error' => 'A user with that email already exists.'], 409);
            }
        } else {
            if ($sessionUser && $sessionUser['id'] === $id && (!$isActive || $role !== 'Admin')) {
                json_out(['error' => 'You cannot deactivate or demote your own active Admin account.'], 400);
            }
            try {
                if ($password !== '') {
                    if (strlen($password) < 8) {
                        json_out(['error' => 'Password must be at least 8 characters.'], 400);
                    }
                    $hash = password_hash($password, PASSWORD_DEFAULT);
                    $stmt = $pdo->prepare("UPDATE users SET full_name = ?, email = ?, role = ?, is_active = ?, password_hash = ? WHERE id = ?");
                    $stmt->execute([$fullName, $email, $role, $isActive ? 1 : 0, $hash, $id]);
                    $pdo->prepare("DELETE FROM erp_sessions WHERE user_id = ?")->execute([$id]);
                } else {
                    $stmt = $pdo->prepare("UPDATE users SET full_name = ?, email = ?, role = ?, is_active = ? WHERE id = ?");
                    $stmt->execute([$fullName, $email, $role, $isActive ? 1 : 0, $id]);
                    if (!$isActive) {
                        $pdo->prepare("DELETE FROM erp_sessions WHERE user_id = ?")->execute([$id]);
                    }
                }
            } catch (PDOException $e) {
                json_out(['error' => 'Could not update staff account (email may already be in use).'], 409);
            }
        }
        json_out(['ok' => true, 'id' => $id]);
        break;

    case 'users_delete':
        require_admin($ADMIN_KEY, $sessionUser);
        $id = trim((string)($body['id'] ?? ''));
        if ($id === '') json_out(['error' => 'Missing user id'], 400);
        if ($sessionUser && $sessionUser['id'] === $id) {
            json_out(['error' => 'You cannot delete your own active Admin account.'], 400);
        }
        $adminCount = (int)$pdo->query("SELECT COUNT(*) FROM users WHERE role = 'Admin' AND is_active = 1")->fetchColumn();
        $targetStmt = $pdo->prepare("SELECT role, is_active FROM users WHERE id = ?");
        $targetStmt->execute([$id]);
        $target = $targetStmt->fetch();
        if (!$target) json_out(['error' => 'User not found'], 404);
        if ($target['role'] === 'Admin' && (int)$target['is_active'] === 1 && $adminCount <= 1) {
            json_out(['error' => 'Cannot delete the last active Admin account.'], 400);
        }
        $pdo->prepare("DELETE FROM users WHERE id = ?")->execute([$id]);
        json_out(['ok' => true]);
        break;

    case 'integration_status':
        require_roles($ADMIN_KEY, $sessionUser, ['Admin', 'Manager']);
        json_out([
            'ok' => true,
            'integrations' => [
                'bkash' => ($BKASH_APP_KEY !== '' && $BKASH_APP_SECRET !== ''),
                'nagad' => ($NAGAD_MERCHANT_ID !== '' && $NAGAD_PRIVATE_KEY !== ''),
                'sslcommerz' => ($SSLCZ_STORE_ID !== '' && $SSLCZ_STORE_PASS !== ''),
                'steadfast' => ($STEADFAST_API_KEY !== '' && $STEADFAST_SECRET_KEY !== ''),
                'pathao' => ($PATHAO_ACCESS_TOKEN !== '' && $PATHAO_STORE_ID > 0),
                'redx' => ($REDX_API_TOKEN !== ''),
                'sms' => ($SMS_API_KEY !== '' && $SMS_ENDPOINT !== ''),
            ],
        ]);
        break;

    case 'bkash_status_callback':
        $providedHook = (string)($_SERVER['HTTP_X_WEBHOOK_SECRET'] ?? '');
        $hookValid = ($GATEWAY_WEBHOOK_SECRET !== '' && $providedHook !== '' && hash_equals($GATEWAY_WEBHOOK_SECRET, $providedHook));
        if (!$hookValid) {
            require_roles($ADMIN_KEY, $sessionUser, ['Admin', 'Manager']);
        }
        $orderRef = trim(substr((string)($body['orderNumber'] ?? $body['merchantInvoiceNumber'] ?? ''), 0, 40));
        $trxId = trim(substr((string)($body['trxID'] ?? $body['paymentRef'] ?? ''), 0, 100));
        $trxStatus = strtolower(trim((string)($body['transactionStatus'] ?? '')));
        if ($orderRef === '' || $trxId === '') {
            json_out(['error' => 'Missing orderNumber or trxID'], 400);
        }
        $newStatus = ($trxStatus === 'completed' || $trxStatus === 'paid') ? 'Confirmed' : 'Pending';
        $stmt = $pdo->prepare("UPDATE orders SET payment_method = 'bKash', payment_ref = ?, status = ? WHERE order_number = ?");
        $stmt->execute([$trxId, $newStatus, $orderRef]);
        if ($stmt->rowCount() === 0) {
            json_out(['ok' => false, 'error' => 'Order not found or unchanged'], 404);
        }
        json_out(['ok' => true, 'orderNumber' => $orderRef, 'status' => $newStatus, 'paymentRef' => $trxId]);
        break;

    case 'nagad_status_callback':
        $providedHook = (string)($_SERVER['HTTP_X_WEBHOOK_SECRET'] ?? '');
        $hookValid = ($GATEWAY_WEBHOOK_SECRET !== '' && $providedHook !== '' && hash_equals($GATEWAY_WEBHOOK_SECRET, $providedHook));
        if (!$hookValid) {
            require_roles($ADMIN_KEY, $sessionUser, ['Admin', 'Manager']);
        }
        $orderRef = trim(substr((string)($body['orderNumber'] ?? $body['order_id'] ?? ''), 0, 40));
        $trxId = trim(substr((string)($body['issuer_payment_ref'] ?? $body['payment_ref_id'] ?? $body['paymentRef'] ?? ''), 0, 100));
        $trxStatus = strtolower(trim((string)($body['status'] ?? '')));
        if ($orderRef === '' || $trxId === '') {
            json_out(['error' => 'Missing orderNumber or payment reference'], 400);
        }
        $newStatus = ($trxStatus === 'success' || $trxStatus === 'completed' || $trxStatus === 'paid') ? 'Confirmed' : 'Pending';
        $stmt = $pdo->prepare("UPDATE orders SET payment_method = 'Nagad', payment_ref = ?, status = ? WHERE order_number = ?");
        $stmt->execute([$trxId, $newStatus, $orderRef]);
        if ($stmt->rowCount() === 0) {
            json_out(['ok' => false, 'error' => 'Order not found or unchanged'], 404);
        }
        json_out(['ok' => true, 'orderNumber' => $orderRef, 'status' => $newStatus, 'paymentRef' => $trxId]);
        break;

    case 'sslcommerz_ipn':
        if ($SSLCZ_STORE_ID === '' || $SSLCZ_STORE_PASS === '') {
            json_out([
                'ok' => false,
                'configured' => false,
                'error' => 'SSLCommerz credentials are not yet configured in nuaz-config.php.',
            ], 503);
        }
        $tranId = trim(substr((string)($_POST['tran_id'] ?? $body['tran_id'] ?? ''), 0, 40));
        $valId = trim(substr((string)($_POST['val_id'] ?? $body['val_id'] ?? ''), 0, 120));
        if ($tranId === '' || $valId === '') {
            json_out(['error' => 'Missing tran_id or val_id'], 400);
        }
        if (!function_exists('curl_init')) {
            json_out(['error' => 'PHP cURL extension is required for SSLCommerz verification.'], 500);
        }
        $baseValidator = $SSLCZ_SANDBOX
            ? 'https://sandbox.sslcommerz.com/validator/api/validationserverAPI.php'
            : 'https://securepay.sslcommerz.com/validator/api/validationserverAPI.php';
        $query = http_build_query([
            'val_id' => $valId,
            'store_id' => $SSLCZ_STORE_ID,
            'store_passwd' => $SSLCZ_STORE_PASS,
            'format' => 'json',
        ]);
        $ch = curl_init($baseValidator . '?' . $query);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 15,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
        ]);
        $raw = curl_exec($ch);
        $httpCode = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        $result = is_string($raw) ? json_decode($raw, true) : null;
        if ($httpCode !== 200 || !is_array($result)) {
            json_out(['ok' => false, 'error' => 'SSLCommerz validation request failed.'], 502);
        }
        $vStatus = strtoupper((string)($result['status'] ?? ''));
        $vTranId = (string)($result['tran_id'] ?? '');
        if (($vStatus === 'VALID' || $vStatus === 'VALIDATED') && $vTranId === $tranId) {
            $bankTranId = substr((string)($result['bank_tran_id'] ?? $valId), 0, 100);
            $stmt = $pdo->prepare("UPDATE orders SET payment_method = 'Card / SSLCommerz', payment_ref = ?, status = 'Confirmed' WHERE order_number = ?");
            $stmt->execute([$bankTranId, $tranId]);
            json_out(['ok' => true, 'orderNumber' => $tranId, 'status' => 'Confirmed', 'paymentRef' => $bankTranId]);
        }
        json_out(['ok' => false, 'error' => 'Transaction could not be validated.'], 400);
        break;

    case 'courier_dispatch_api':
        require_roles($ADMIN_KEY, $sessionUser, ['Admin', 'Manager']);
        $orderId = trim(substr((string)($body['orderId'] ?? ''), 0, 64));
        $provider = trim((string)($body['provider'] ?? ''));
        $allowedProviders = ['Steadfast', 'Pathao', 'RedX'];
        if ($orderId === '' || !in_array($provider, $allowedProviders, true)) {
            json_out(['ok' => false, 'error' => 'Select a valid order and API courier (Steadfast, Pathao, or RedX).'], 400);
        }
        $orderStmt = $pdo->prepare("SELECT * FROM orders WHERE id = ? LIMIT 1");
        $orderStmt->execute([$orderId]);
        $order = $orderStmt->fetch();
        if (!$order) {
            json_out(['ok' => false, 'error' => 'Order not found in MySQL database.'], 404);
        }
        $hasKeys = false;
        if ($provider === 'Steadfast') $hasKeys = ($STEADFAST_API_KEY !== '' && $STEADFAST_SECRET_KEY !== '');
        if ($provider === 'Pathao') $hasKeys = ($PATHAO_ACCESS_TOKEN !== '' && $PATHAO_STORE_ID > 0);
        if ($provider === 'RedX') $hasKeys = ($REDX_API_TOKEN !== '');
        if (!$hasKeys) {
            json_out([
                'ok' => false,
                'configured' => false,
                'message' => "Live {$provider} API credentials are not yet configured in nuaz-config.php. Use manual tracking link booking until merchant keys are provided.",
            ]);
        }
        if (!function_exists('curl_init')) {
            json_out(['ok' => false, 'configured' => true, 'error' => 'PHP cURL extension is required for live courier dispatch.'], 500);
        }

        // Strict hardcoded official HTTPS endpoint allowlist
        $codAmount = ($order['payment_method'] === 'COD') ? (float)$order['total'] : 0;
        $endpoint = '';
        $headers = ['Content-Type: application/json', 'Accept: application/json'];
        $payload = [];
        if ($provider === 'Steadfast') {
            $endpoint = 'https://portal.packzy.com/api/v1/create_order';
            $headers[] = 'Api-Key: ' . $STEADFAST_API_KEY;
            $headers[] = 'Secret-Key: ' . $STEADFAST_SECRET_KEY;
            $payload = [
                'invoice' => (string)$order['order_number'],
                'recipient_name' => (string)$order['customer_name'],
                'recipient_phone' => (string)$order['customer_phone'],
                'recipient_address' => (string)$order['address'],
                'cod_amount' => $codAmount,
                'note' => (string)($order['order_note'] ?? ''),
            ];
        } elseif ($provider === 'Pathao') {
            $endpoint = 'https://api-hermes.pathao.com/aladdin/api/v1/orders';
            $headers[] = 'Authorization: Bearer ' . $PATHAO_ACCESS_TOKEN;
            $payload = [
                'store_id' => $PATHAO_STORE_ID,
                'merchant_order_id' => (string)$order['order_number'],
                'recipient_name' => (string)$order['customer_name'],
                'recipient_phone' => (string)$order['customer_phone'],
                'recipient_address' => (string)$order['address'],
                'delivery_type' => 48,
                'item_type' => 2,
                'item_quantity' => 1,
                'item_weight' => 0.5,
                'amount_to_collect' => (int)round($codAmount),
            ];
        } else {
            $endpoint = 'https://openapi.redx.com.bd/v1.0.0-beta/parcel';
            $headers[] = 'API-ACCESS-TOKEN: Bearer ' . $REDX_API_TOKEN;
            $payload = [
                'customer_name' => (string)$order['customer_name'],
                'customer_phone' => (string)$order['customer_phone'],
                'delivery_area' => (string)$order['delivery_zone'],
                'customer_address' => (string)$order['address'],
                'merchant_invoice_id' => (string)$order['order_number'],
                'cash_collection_amount' => (int)round($codAmount),
                'parcel_weight' => 500,
            ];
        }

        $ch = curl_init($endpoint);
        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 20,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_POSTFIELDS => json_encode($payload, JSON_UNESCAPED_UNICODE),
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
        ]);
        $respBody = curl_exec($ch);
        $httpCode = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        $resp = is_string($respBody) ? json_decode($respBody, true) : null;
        if ($httpCode < 200 || $httpCode >= 300 || !is_array($resp)) {
            json_out(['ok' => false, 'configured' => true, 'message' => "{$provider} API returned HTTP {$httpCode}. Verify credentials and payload."], 502);
        }

        $trackingId = '';
        $trackingUrl = '';
        if ($provider === 'Steadfast') {
            $trackingId = (string)($resp['consignment']['tracking_code'] ?? $resp['consignment']['consignment_id'] ?? '');
            $trackingUrl = $trackingId !== '' ? 'https://steadfast.com.bd/t/' . rawurlencode($trackingId) : '';
        } elseif ($provider === 'Pathao') {
            $trackingId = (string)($resp['data']['consignment_id'] ?? '');
            $trackingUrl = $trackingId !== '' ? 'https://merchant.pathao.com/tracking?consignment_id=' . rawurlencode($trackingId) : '';
        } else {
            $trackingId = (string)($resp['tracking_id'] ?? '');
            $trackingUrl = $trackingId !== '' ? 'https://redx.com.bd/track-global-parcel/?trackingId=' . rawurlencode($trackingId) : '';
        }

        if ($trackingId === '') {
            json_out(['ok' => false, 'configured' => true, 'message' => "{$provider} accepted the request, but no tracking code was returned."], 502);
        }
        $safeUrl = sanitize_http_url($trackingUrl);
        $upd = $pdo->prepare("UPDATE orders SET status = 'Shipped', courier_provider = ?, courier_tracking_id = ?, courier_tracking_url = ?, courier_booked_at = NOW() WHERE id = ?");
        $upd->execute([$provider, $trackingId, $safeUrl, $orderId]);
        json_out(['ok' => true, 'configured' => true, 'trackingId' => $trackingId, 'trackingUrl' => $safeUrl]);
        break;

    default:
        json_out(['service' => 'Nuaz Gallery Live API', 'status' => 'ready']);
}
