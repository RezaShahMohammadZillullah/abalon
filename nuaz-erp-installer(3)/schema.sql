-- =====================================================================
-- Nuaz Gallery — Complete cPanel MySQL 8.0 / MariaDB Schema
-- Prepared by Vartex Engineering (vartexengg.com)
-- Import directly in cPanel -> phpMyAdmin -> Import
-- =====================================================================

SET NAMES utf8mb4;
SET FOREIGN_KEY_CHECKS = 0;

CREATE TABLE IF NOT EXISTS categories (
  id VARCHAR(40) PRIMARY KEY,
  name VARCHAR(120) NOT NULL,
  slug VARCHAR(120) NOT NULL UNIQUE,
  sort_order INT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO categories (id, name, slug, sort_order) VALUES
  ('garments', 'Ladies & Kids Garments', 'garments', 1),
  ('leather', 'Leather & Accessories', 'leather', 2),
  ('jewelry', 'Heritage Jewelry', 'jewelry', 3),
  ('cosmetics', 'Beauty & Care', 'cosmetics', 4);

CREATE TABLE IF NOT EXISTS products (
  id VARCHAR(64) PRIMARY KEY,
  category_id VARCHAR(40) NOT NULL,
  audience ENUM('women', 'kids') NOT NULL DEFAULT 'women',
  name VARCHAR(200) NOT NULL,
  slug VARCHAR(220) NOT NULL UNIQUE,
  subcategory VARCHAR(100) NULL,
  collection_tags VARCHAR(160) NULL,
  concern_tags VARCHAR(320) NULL,
  original_price DECIMAL(10,2) NULL,
  size_chart_type VARCHAR(40) NULL,
  description TEXT,
  fabric_or_material VARCHAR(180),
  includes_text TEXT NULL,
  fit_note TEXT NULL,
  care_note TEXT NULL,
  delivery_estimate VARCHAR(180) NULL,
  image_url VARCHAR(500),
  is_featured TINYINT(1) NOT NULL DEFAULT 0,
  badge_text VARCHAR(60) NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_products_category FOREIGN KEY (category_id) REFERENCES categories(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS product_variants (
  id VARCHAR(64) PRIMARY KEY,
  product_id VARCHAR(64) NOT NULL,
  sku VARCHAR(80) NOT NULL UNIQUE,
  label VARCHAR(160) NOT NULL,
  size_name VARCHAR(40) NULL,
  color_or_shade VARCHAR(80) NOT NULL,
  swatch_hex VARCHAR(16) NULL,
  stock_qty INT NOT NULL DEFAULT 0,
  low_stock_threshold INT NOT NULL DEFAULT 3,
  initial_stock INT NULL,
  daily_sales_rate DECIMAL(6,2) NOT NULL DEFAULT 0.50,
  lead_time_days INT NOT NULL DEFAULT 3,
  safety_stock INT NOT NULL DEFAULT 1,
  supplier_route VARCHAR(160) NULL,
  cost_price DECIMAL(10,2) NOT NULL DEFAULT 0.00,
  selling_price DECIMAL(10,2) NOT NULL DEFAULT 0.00,
  batch_code VARCHAR(60) NULL,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_variants_product FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS users (
  id VARCHAR(64) PRIMARY KEY,
  full_name VARCHAR(120) NOT NULL,
  email VARCHAR(160) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('Admin', 'Manager', 'Cashier') NOT NULL DEFAULT 'Cashier',
  is_active TINYINT(1) NOT NULL DEFAULT 1,
  last_login_at DATETIME NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS erp_sessions (
  token_hash CHAR(64) PRIMARY KEY,
  user_id VARCHAR(64) NOT NULL,
  role ENUM('Admin', 'Manager', 'Cashier') NOT NULL,
  expires_at DATETIME NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_sessions_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS orders (
  id VARCHAR(64) PRIMARY KEY,
  order_number VARCHAR(40) NOT NULL UNIQUE,
  channel ENUM('Online', 'Counter POS') NOT NULL,
  customer_name VARCHAR(160) NOT NULL,
  customer_phone VARCHAR(30) NOT NULL,
  customer_email VARCHAR(160) NULL,
  delivery_zone ENUM('Inside Dhaka', 'Outside Dhaka', 'Walk-In Pickup') NOT NULL,
  address TEXT NOT NULL,
  subtotal DECIMAL(10,2) NOT NULL,
  discount DECIMAL(10,2) NOT NULL DEFAULT 0.00,
  delivery_fee DECIMAL(10,2) NOT NULL DEFAULT 0.00,
  total DECIMAL(10,2) NOT NULL,
  total_cost DECIMAL(10,2) NOT NULL DEFAULT 0.00,
  payment_method ENUM('COD', 'bKash', 'Nagad', 'Card', 'Cash') NOT NULL DEFAULT 'COD',
  payment_ref VARCHAR(120) NULL,
  status ENUM('Pending', 'Confirmed', 'Packed', 'Shipped', 'In Transit', 'Delivered', 'Returned', 'Cancelled') NOT NULL DEFAULT 'Pending',
  courier_provider VARCHAR(40) NULL,
  courier_tracking_id VARCHAR(120) NULL,
  courier_tracking_url VARCHAR(500) NULL,
  courier_booked_at DATETIME NULL,
  order_note TEXT NULL,
  created_by_role VARCHAR(30) NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS order_items (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  order_id VARCHAR(64) NOT NULL,
  product_id VARCHAR(64) NOT NULL,
  variant_id VARCHAR(64) NOT NULL,
  sku VARCHAR(80) NOT NULL,
  product_name VARCHAR(200) NOT NULL,
  variant_label VARCHAR(160) NOT NULL,
  quantity INT NOT NULL,
  unit_price DECIMAL(10,2) NOT NULL,
  unit_cost DECIMAL(10,2) NOT NULL DEFAULT 0.00,
  CONSTRAINT fk_items_order FOREIGN KEY (order_id) REFERENCES orders(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS incomplete_orders (
  id VARCHAR(64) PRIMARY KEY,
  customer_name VARCHAR(160) NULL,
  customer_phone VARCHAR(30) NOT NULL,
  delivery_zone ENUM('Inside Dhaka', 'Outside Dhaka') NOT NULL DEFAULT 'Inside Dhaka',
  address TEXT NULL,
  items_json LONGTEXT NOT NULL,
  estimated_total DECIMAL(10,2) NOT NULL DEFAULT 0.00,
  recovery_status ENUM('Open', 'Contacted', 'Converted', 'Dismissed') NOT NULL DEFAULT 'Open',
  last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS supplier_grns (
  id VARCHAR(64) PRIMARY KEY,
  grn_number VARCHAR(40) NOT NULL UNIQUE,
  supplier_name VARCHAR(180) NOT NULL,
  invoice_ref VARCHAR(100) NULL,
  variant_id VARCHAR(64) NOT NULL,
  sku VARCHAR(80) NOT NULL,
  quantity_added INT NOT NULL,
  unit_cost DECIMAL(10,2) NOT NULL,
  batch_code VARCHAR(60) NULL,
  notes TEXT NULL,
  received_by VARCHAR(30) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_grn_variant FOREIGN KEY (variant_id) REFERENCES product_variants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS wastage_logs (
  id VARCHAR(64) PRIMARY KEY,
  variant_id VARCHAR(64) NOT NULL,
  sku VARCHAR(80) NOT NULL,
  quantity_removed INT NOT NULL,
  reason ENUM('Damaged', 'Shade Defect', 'Showroom Display', 'Stock Count Adjustment') NOT NULL,
  notes TEXT NULL,
  logged_by VARCHAR(30) NOT NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_wastage_variant FOREIGN KEY (variant_id) REFERENCES product_variants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS audit_logs (
  id BIGINT AUTO_INCREMENT PRIMARY KEY,
  actor_role VARCHAR(30) NOT NULL,
  action VARCHAR(120) NOT NULL,
  target VARCHAR(120) NOT NULL,
  detail TEXT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS store_settings (
  setting_key VARCHAR(80) PRIMARY KEY,
  setting_value TEXT,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

SET FOREIGN_KEY_CHECKS = 1;
