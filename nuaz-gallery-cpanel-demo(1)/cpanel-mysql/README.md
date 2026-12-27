# Nuaz Gallery — Live cPanel MySQL Setup Guide

Prepared by **Vartex Engineering** (`vartexengg.com`)

## 1. Create MySQL Database in cPanel
1. Open **cPanel → MySQL® Databases** (or Database Wizard).
2. Create a database (e.g., `cpaneluser_nuaz`) and a user with a strong password.
3. Grant **ALL PRIVILEGES** to the user on that database.
4. Open **phpMyAdmin**, select the new database, and **Import** `schema.sql`.

## 2. Configure Secrets Safely (Outside `public_html`)
Create a file one level ABOVE `public_html` (e.g., `/home/cpaneluser/nuaz-config.php`):

```php
<?php
return [
  'DB_HOST' => 'localhost',
  'DB_NAME' => 'cpaneluser_nuaz',
  'DB_USER' => 'cpaneluser_dbuser',
  'DB_PASS' => 'YOUR_STRONG_PASSWORD',
  'ADMIN_KEY' => 'CHOOSE_A_LONG_PRIVATE_ADMIN_SYNC_KEY',
];
```

## 3. Upload `api.php` & Sync Your Catalog
1. Upload `api.php` to `/public_html/<your-demo-folder>/api/api.php`.
2. Open your live site's admin panel at `https://yourdomain.com/<folder>/#/erp`.
3. Go to **Settings & Backup → Live cPanel MySQL Sync**.
4. Enter your **Admin Sync Key** (kept in memory only) and click:
   - **Test Connection**
   - **Push Catalog & Prices to MySQL**
5. From then on, every customer on any mobile or computer sees your live prices and stock directly from MySQL, and online orders automatically deduct stock in MySQL!
