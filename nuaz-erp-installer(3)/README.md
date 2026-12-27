# Nuaz Gallery ERP — Standalone Installation Package

Prepared by **Vartex Engineering** (`vartexengg.com`)

This is a completely **separate, role-and-password protected ERP + Counter POS frontend** packaged with its own web installer (`install.php`) and MySQL/PHP backend (`api/api.php`).

## 3-Step Installation (cPanel / Apache + PHP 8.0+ + MySQL)

1. **Create a MySQL Database**: In cPanel → **MySQL® Databases**, create a database and user with **ALL PRIVILEGES**.
2. **Upload & Extract**: Upload `nuaz-erp-installer.zip` into a dedicated folder (for example `public_html/erp/` or a subdomain like `erp.yourdomain.com`) and extract it.
3. **Run the Installer**: Open `https://yourdomain.com/erp/install.php` in your browser:
   - Enter your MySQL Host, Database Name, Username, and Password.
   - Create your first **Admin** account (name, email, and strong password).
   - Click **Install Nuaz Gallery ERP** — it imports `schema.sql`, stores config outside `public_html` (`nuaz-config.php`), generates your **Storefront Sync Key**, and locks itself.
   - **Important:** Delete `install.php` from cPanel File Manager after installation.

## Staff Roles
- **Admin**: Full ERP, catalog/price edits, CSV import, couriers, settings, MySQL sync, **Staff & Access** (create/reset Manager & Cashier passwords), and Counter POS.
- **Manager**: Stock, reorder alerts, GRN/wastage, orders, courier selection & tracking, incomplete carts, and Counter POS.
- **Cashier**: Counter POS billing & thermal receipts, plus read-only view of ERP orders and stock.

## Connecting Your Separate Storefront
If you host your customer-facing storefront (`nuaz-gallery-cpanel-demo.zip`) on the same cPanel hosting account:
1. Both apps automatically read the same `nuaz-config.php` database when placed on the same cPanel account.
2. In your storefront's `api/api.php` or **ERP → Settings & Backup → Live cPanel MySQL Sync**, click **Push Catalog & Prices to MySQL** once to publish all items and live prices to customer devices.
