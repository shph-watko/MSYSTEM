# MSYSTEM

ระบบร้านค้าดิจิทัลสำหรับแอปพรีเมียม เติมเกม และฟอนต์ ใช้ Cloudflare Workers + D1 + R2

## ความสามารถหลัก
- Google Sign-In เท่านั้น; ใช้ชื่อ อีเมล และรูปจาก Google โดยแก้ไขชื่อที่แสดงได้
- หน้าร้านโทนฟ้าพาสเทล–ครีม, responsive, bottom navigation, centered modal, Lucide icons
- QR PromptPay, อัปโหลดสลิป, ตรวจสอบผ่าน Thunder และคิวตรวจสอบด้วยแอดมิน
- จัดการออเดอร์แยกประเภท, ติดตามสถานะอัตโนมัติทุก 4 วินาทีขณะเปิดหน้ารายการ
- เติมเกมเป็น Manual เท่านั้น; Auto Delivery ใช้เฉพาะสินค้าดิจิทัลที่มีสต็อกและไม่รวมเกม
- Member/VIP, คะแนน, คูปอง, Flash Sale, รีวิวสินค้าที่ซื้อจริง
- Affiliate, referral, commission, withdrawal
- Ticket, refund/claim, activity log, notifications, abnormal-order alerts
- Admin: สินค้า, หมวดหมู่, สมาชิก, ออเดอร์, คิวงาน, ชำระเงิน, สลิป, สต็อก, การเงิน, รายจ่าย, รายงาน, อีเมล, เนื้อหาเว็บ, รีวิว, Ticket, คืนเงินและการตั้งค่า

## Cloudflare resources
| Resource | Name |
|---|---|
| Worker | msystem |
| D1 | msystem-db |
| R2 | msystem-assets |

D1 ID in wrangler.jsonc: 9749f6d3-7324-4afc-a2a4-f38240b2d385.

The existing D1 database was migrated in place. Migrations 0002 and 0003 have been applied without deleting existing rows. For a brand-new D1 database, run schema/fresh-install.sql once; it creates the complete current schema and seeds default categories, membership tiers and settings.

## Setup before accepting customers
Open Cloudflare Dashboard → Workers & Pages → msystem → Settings → Variables and Secrets.

| Variable / Secret | Type | Value |
|---|---|---|
| GOOGLE_CLIENT_ID | Variable | Google OAuth Web Client ID |
| ADMIN_EMAIL | Secret | Owner's exact Google account email |
| THUNDER_API_KEY | Secret | Thunder API key with QR + slip verification permission |
| PROMPTPAY_MSISDN | Secret | Store's registered PromptPay phone / ID / e-wallet |
| APP_SECRET | Secret | Random long secret (32+ chars) for encrypting digital inventory |
| GMAIL_USER | Secret | Store sender Gmail |
| GMAIL_APP_PASSWORD | Secret | Gmail App Password, not the regular password |

Required bindings are DB → D1 msystem-db and MEDIA → R2 msystem-assets. wrangler.jsonc contains these resource names and IDs.

### Google Sign-In
1. Create a project in Google Cloud Console and configure OAuth consent.
2. Create OAuth Client ID (Web application).
3. Add the store's exact origin to Authorized JavaScript origins, e.g. https://msystem.your-workers-dev-subdomain.workers.dev.
4. Set GOOGLE_CLIENT_ID in Worker Variables.
5. Set ADMIN_EMAIL to the owner email. Sign in with that exact Google account to receive admin access.
6. Google ID tokens are verified on the Worker; sessions use a secure HttpOnly cookie. There is no password login.

### Thunder / PromptPay
1. Activate Thunder and obtain an API key with QR generation and bank slip verification enabled.
2. Set THUNDER_API_KEY and PROMPTPAY_MSISDN as Worker Secrets.
3. QR generation calls Thunder PromptPay QR API; slip upload is sent to Thunder's bank verification API.
4. Verification failures or uncertain responses go to manual review. An uploaded image alone never marks an order paid.
5. Test a low-value order and reconcile it with the actual receiving bank account before opening sales.

### Gmail
1. Use a dedicated store Gmail account and enable 2-Step Verification.
2. Create an App Password if permitted for that account.
3. Set GMAIL_USER and GMAIL_APP_PASSWORD as Worker Secrets.
4. Test from Admin → Settings → Test Email. SMTP delivery must be validated on the deployed Worker before relying on it. In-app notifications and order history remain available if email is not configured.

## Local development and deployment
- Node.js 22+
- npm install
- Copy .dev.vars.example to .dev.vars and fill development credentials
- npm run dev
- npm run check
- npx wrangler deploy

GitHub Actions runs npm run check on pushes and pull requests. Never commit .dev.vars, API keys, App Passwords or bank credentials.

## Scheduled tasks
wrangler.jsonc schedules a cron every 15 minutes for old pending orders, expired Flash Sale campaigns, affiliate commission release after the holding period, and late-order alerts.

## Operational rules
- Game top-ups are always manual. The Worker forces game products to delivery_mode=manual and rejects games in the Auto Delivery inventory endpoint.
- Auto Delivery is for stock-backed digital products only.
- Only mark a refund as refunded after the actual bank transfer is completed.
- Reviews are only accepted after a completed order and require admin approval.
- Configure store terms, privacy policy and refund/claim rules before public launch.
- Order list refresh is short-interval polling (4 seconds), not WebSocket push.
- Live Google login, Thunder payments and Gmail notifications require the owner's real credentials and an end-to-end test. Those credentials are intentionally not in this repository.

## Files
- src/index.js — Worker API and business rules
- src/ui.js — storefront, member and admin UI
- schema/fresh-install.sql — full new D1 schema
- migrations/0002_msystem_features.sql and 0003_admin_finance_content.sql — upgrades applied to the existing database
- wrangler.jsonc — Worker, D1, R2 and cron configuration
