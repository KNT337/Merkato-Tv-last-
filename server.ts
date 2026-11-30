import crypto from 'crypto';
import dotenv from 'dotenv';
import express, { Express, Request, Response } from 'express';
import rateLimit from 'express-rate-limit';
import fs from 'fs';
import helmet from 'helmet';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import { z } from 'zod';
import { registerAdminRoutes } from './server/adminRoutes.ts';
import {
  extractBearer,
  requireCustomer,
  safeJsonParse,
  signToken,
  TokenPayload,
} from './server/auth.ts';
import { startDailyBackupScheduler } from './server/backups.ts';
import { db, hashPassword, initDatabase, verifyPassword } from './server/db.ts';
import {
  mapOrderRow,
  mapProductRow,
  normalizePhone,
  sweepPendingApprovalsAndRevisions,
} from './server/mappers.ts';
import {
  assertProductionSecurityEnv,
  createPowChallenge,
  verifyPowSolution,
} from './server/security.ts';

dotenv.config();

function waitMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function getApprovedWhereClause(): string {
  return "status = 'approved' AND (publish_at IS NULL OR publish_at <= ?)";
}

function consumePowOrFail(req: Request, res: Response): boolean {
  const body = req.body as { challenge?: string; nonce?: string };
  const check = verifyPowSolution(String(body?.challenge || ''), String(body?.nonce || ''));
  if (!check.ok || !check.challengeId) {
    res.status(400).json({ error: 'Security challenge verification failed. Please retry.' });
    return false;
  }

  const nowIso = new Date().toISOString();
  const tenMinAgoIso = new Date(Date.now() - 10 * 60 * 1000).toISOString();
  try {
    db.prepare('DELETE FROM used_pow_nonces WHERE used_at < ?').run(tenMinAgoIso);
    db.prepare('INSERT INTO used_pow_nonces (challenge_id, used_at) VALUES (?, ?)').run(check.challengeId, nowIso);
    return true;
  } catch {
    res.status(400).json({ error: 'Security challenge already consumed. Please submit again.' });
    return false;
  }
}

export async function createApp(options?: { skipVite?: boolean }): Promise<Express> {
  assertProductionSecurityEnv();
  initDatabase();

  const app = express();
  app.set('trust proxy', 1);

  const isProd = process.env.NODE_ENV === 'production';
  const isTest = process.env.NODE_ENV === 'test' || process.env.MERKATO_DISABLE_RATE_LIMIT === '1';

  app.use(
    helmet({
      contentSecurityPolicy: isProd
        ? {
            directives: {
              defaultSrc: ["'self'"],
              scriptSrc: ["'self'", "'unsafe-inline'"],
              styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
              fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'],
              imgSrc: ["'self'", 'data:', 'blob:', 'https:'],
              mediaSrc: ["'self'", 'blob:', 'https:'],
              connectSrc: ["'self'", 'https:'],
              objectSrc: ["'none'"],
              baseUri: ["'self'"],
            },
          }
        : false,
      frameguard: false,
      crossOriginEmbedderPolicy: false,
    })
  );

  // Larger JSON body limit strictly scoped to admin media upload routes
  const mediaJsonParser = express.json({ limit: '6mb' });
  app.use(
    [
      '/api/admin/products',
      '/api/admin/products/*',
      '/api/admin/categories',
      '/api/admin/categories/*',
      '/api/admin/slides',
      '/api/admin/slides/*',
      '/api/admin/site-settings',
      '/api/admin/tv-settings',
    ],
    mediaJsonParser
  );
  // Default compact JSON parser for all other routes
  app.use(express.json({ limit: '100kb' }));

  const publicAuthLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: isTest ? 5000 : 30,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many login or registration attempts. Please try again later.' },
  });

  const publicGateFormLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: isTest ? 5000 : 25,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many submissions from this IP. Please wait a few minutes.' },
  });

  // Register complete hardened /api/admin/* endpoints
  registerAdminRoutes(app);

  // Stateless SHA-256 Proof-of-Work challenge for public contact & review forms
  app.get('/api/security/challenge', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json(createPowChallenge(12));
  });

  // Public SEO routes (strictly approved & published products only)
  app.get('/robots.txt', (_req, res) => {
    const site = db.prepare('SELECT production_domain FROM site_settings WHERE id = 1').get() as
      | { production_domain: string }
      | undefined;
    const domain = (site?.production_domain || 'https://merkatotv.et').replace(/\/+$/, '');
    res.type('text/plain').send(`User-agent: *\nAllow: /\nDisallow: /admin\nSitemap: ${domain}/sitemap.xml\n`);
  });

  app.get('/sitemap.xml', (_req, res) => {
    const nowIso = new Date().toISOString();
    const site = db.prepare('SELECT production_domain FROM site_settings WHERE id = 1').get() as
      | { production_domain: string }
      | undefined;
    const domain = (site?.production_domain || 'https://merkatotv.et').replace(/\/+$/, '');
    const products = db
      .prepare(`SELECT slug, updated_at FROM products WHERE ${getApprovedWhereClause()}`)
      .all(nowIso) as { slug: string; updated_at: string }[];
    const staticRoutes = ['', '/shop', '/live-tv', '/categories', '/deals', '/track-order', '/about', '/contact'];
    const urls = [
      ...staticRoutes.map((r) => `<url><loc>${domain}${r}</loc><changefreq>daily</changefreq></url>`),
      ...products.map(
        (p) => `<url><loc>${domain}/product/${encodeURIComponent(p.slug)}</loc><lastmod>${p.updated_at.slice(0, 10)}</lastmod></url>`
      ),
    ];
    res
      .type('application/xml')
      .send(`<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.join('\n')}\n</urlset>`);
  });

  // Public Storefront Bootstrap Data (strictly approved products only)
  app.get('/api/bootstrap', (_req, res) => {
    sweepPendingApprovalsAndRevisions();
    const nowIso = new Date().toISOString();
    const categories = db.prepare('SELECT * FROM categories ORDER BY sort_order ASC').all();
    const productRows = db
      .prepare(`SELECT * FROM products WHERE ${getApprovedWhereClause()} ORDER BY id DESC`)
      .all(nowIso) as Record<string, unknown>[];
    const approvedIds = new Set(productRows.map((p) => Number(p.id)));
    const slides = (db.prepare('SELECT * FROM hero_slides WHERE active = 1 ORDER BY id ASC').all() as Record<string, unknown>[]).map(
      (s) => ({
        ...s,
        active: Boolean(s.active),
      })
    );
    const tvRow = db.prepare('SELECT * FROM tv_settings WHERE id = 1').get() as Record<string, unknown> | undefined;
    const siteRow = db.prepare('SELECT * FROM site_settings WHERE id = 1').get() as Record<string, unknown> | undefined;

    const featuredTvId =
      tvRow?.featured_product_id && approvedIds.has(Number(tvRow.featured_product_id))
        ? Number(tvRow.featured_product_id)
        : null;

    res.json({
      categories,
      products: productRows.map(mapProductRow),
      hero_slides: slides,
      tv_settings: tvRow
        ? {
            stream_url: String(tvRow.stream_url || ''),
            program_title_en: String(tvRow.program_title_en),
            program_title_am: String(tvRow.program_title_am),
            presenter_name: String(tvRow.presenter_name),
            presenter_title: String(tvRow.presenter_title),
            featured_product_id: featuredTvId,
            is_live: Boolean(tvRow.is_live),
            schedule: safeJsonParse(String(tvRow.schedule_json || '[]'), []),
            recorded_programs: safeJsonParse(String(tvRow.recorded_programs_json || '[]'), []),
          }
        : null,
      site_settings: siteRow
        ? {
            production_domain: String(siteRow.production_domain),
            business_phone: String(siteRow.business_phone),
            whatsapp_number: String(siteRow.whatsapp_number),
            email: String(siteRow.email),
            address_en: String(siteRow.address_en),
            address_am: String(siteRow.address_am),
            hours_en: String(siteRow.hours_en),
            hours_am: String(siteRow.hours_am),
            logo_data_url: String(siteRow.logo_data_url || ''),
            delivery_zones: safeJsonParse(String(siteRow.delivery_zones_json || '[]'), []),
            payment_providers: safeJsonParse(String(siteRow.payment_providers_json || '[]'), []),
            social_links: safeJsonParse(String(siteRow.social_links_json || '{}'), {
              facebook: '',
              telegram: '',
              tiktok: '',
              youtube: '',
              instagram: '',
            }),
            announcement_bar: safeJsonParse(String(siteRow.announcement_bar_json || '{}'), {
              enabled: false,
              text_en: '',
              text_am: '',
              link: '/deals',
            }),
            page_content: safeJsonParse(String(siteRow.page_content_json || '{}'), {}),
          }
        : null,
    });
  });

  // Public Product listing & filtering (strictly approved & published)
  app.get('/api/products', (req, res) => {
    const nowIso = new Date().toISOString();
    const rows = db
      .prepare(`SELECT * FROM products WHERE ${getApprovedWhereClause()} ORDER BY id DESC`)
      .all(nowIso) as Record<string, unknown>[];
    let products = rows.map(mapProductRow);

    const q = String(req.query.q || '').trim().toLowerCase();
    const category = String(req.query.category || '').trim();
    const brand = String(req.query.brand || '').trim();
    const inStock = req.query.inStock === 'true';
    const minPrice = Number(req.query.minPrice || 0);
    const maxPrice = Number(req.query.maxPrice || 0);

    if (q) {
      products = products.filter(
        (p) =>
          p.name_en.toLowerCase().includes(q) ||
          p.name_am.toLowerCase().includes(q) ||
          p.sku.toLowerCase().includes(q) ||
          p.brand.toLowerCase().includes(q) ||
          p.description_en.toLowerCase().includes(q)
      );
    }
    if (category && category !== 'all') {
      products = products.filter((p) => p.category_slug === category);
    }
    if (brand && brand !== 'all') {
      products = products.filter((p) => p.brand === brand);
    }
    if (inStock) {
      products = products.filter((p) => p.stock > 0);
    }
    if (minPrice > 0) {
      products = products.filter((p) => p.price_etb >= minPrice);
    }
    if (maxPrice > 0) {
      products = products.filter((p) => p.price_etb <= maxPrice);
    }

    res.json(products);
  });

  // Public Product detail (strictly approved & published; only approved reviews shown)
  app.get('/api/products/:identifier', (req, res) => {
    const nowIso = new Date().toISOString();
    const idParam = req.params.identifier;
    const isNumeric = /^\d+$/.test(idParam);
    const row = (
      isNumeric
        ? db.prepare(`SELECT * FROM products WHERE id = ? AND ${getApprovedWhereClause()}`).get(Number(idParam), nowIso)
        : db.prepare(`SELECT * FROM products WHERE slug = ? AND ${getApprovedWhereClause()}`).get(idParam, nowIso)
    ) as Record<string, unknown> | undefined;

    if (!row) {
      res.status(404).json({ error: 'Product not found.' });
      return;
    }

    if (req.query.qr === '1') {
      db.prepare('UPDATE products SET qr_scan_count = qr_scan_count + 1 WHERE id = ?').run(Number(row.id));
      row.qr_scan_count = Number(row.qr_scan_count || 0) + 1;
    }

    const reviews = db
      .prepare("SELECT id, product_id, customer_name, rating, comment, created_at FROM reviews WHERE product_id = ? AND status = 'approved' ORDER BY id DESC")
      .all(Number(row.id));

    res.json({
      product: mapProductRow(row),
      reviews,
    });
  });

  // Public Product Review Submission (with PoW + Moderation Queue)
  app.post('/api/products/:id/reviews', publicGateFormLimiter, async (req, res) => {
    const startedAt = Date.now();
    if (!consumePowOrFail(req, res)) return;

    const productId = Number(req.params.id);
    const parsed = z
      .object({
        customer_name: z.string().trim().min(1).max(80),
        rating: z.coerce.number().int().min(1).max(5),
        comment: z.string().trim().min(1).max(1000),
      })
      .safeParse(req.body);

    if (!parsed.success) {
      res.status(400).json({ error: 'Name, rating (1-5), and comment are required.' });
      return;
    }

    const nowIso = new Date().toISOString();
    const exists = db
      .prepare(`SELECT id FROM products WHERE id = ? AND ${getApprovedWhereClause()}`)
      .get(productId, nowIso);
    if (!exists) {
      res.status(404).json({ error: 'Product not found.' });
      return;
    }

    // Save customer review as pending for staff moderation
    db.prepare(
      "INSERT INTO reviews (product_id, customer_name, rating, comment, status, created_at) VALUES (?, ?, ?, ?, 'pending', ?)"
    ).run(productId, parsed.data.customer_name, parsed.data.rating, parsed.data.comment, nowIso);

    const elapsed = Date.now() - startedAt;
    if (elapsed < 120) await waitMs(120 - elapsed);

    res.status(201).json({
      success: true,
      message: 'Thank you! Your review has been submitted and is awaiting moderation.',
    });
  });

  // Public Order Creation (rejects unapproved/scheduled products)
  app.post('/api/orders', (req, res) => {
    const token = extractBearer(req);
    const customerId = token?.type === 'customer' ? token.sub : null;

    const {
      customer_name,
      phone,
      alt_phone,
      region,
      city,
      subcity,
      woreda,
      address_detail,
      instructions,
      payment_method,
      zone_id,
      items,
    } = req.body as {
      customer_name?: string;
      phone?: string;
      alt_phone?: string;
      region?: string;
      city?: string;
      subcity?: string;
      woreda?: string;
      address_detail?: string;
      instructions?: string;
      payment_method?: string;
      zone_id?: string;
      items?: Array<{ product_id: number; quantity: number; color?: string; size?: string }>;
    };

    if (!customer_name?.trim() || !phone?.trim() || !region?.trim() || !city?.trim() || !address_detail?.trim() || !payment_method?.trim()) {
      res.status(400).json({ error: 'Please complete all required customer and Ethiopian delivery fields.' });
      return;
    }

    if (!Array.isArray(items) || items.length === 0) {
      res.status(400).json({ error: 'Your cart is empty.' });
      return;
    }

    const siteRow = db.prepare('SELECT delivery_zones_json, payment_providers_json FROM site_settings WHERE id = 1').get() as {
      delivery_zones_json: string;
      payment_providers_json: string;
    };
    const zones = safeJsonParse<Array<{ id: string; region: string; city: string; fee_etb: number; active: boolean }>>(
      siteRow.delivery_zones_json,
      []
    );
    const providers = safeJsonParse<Array<{ id: string; name: string; enabled: boolean; configured: boolean }>>(
      siteRow.payment_providers_json,
      []
    );

    const selectedProvider = providers.find((p) => p.id === payment_method && p.enabled);
    if (!selectedProvider) {
      res.status(400).json({ error: 'Selected payment method is not currently enabled.' });
      return;
    }

    let deliveryFee = 200;
    const matchedZone = zones.find((z) => z.id === zone_id && z.active) || zones.find((z) => z.region === region && z.active);
    if (matchedZone) {
      deliveryFee = matchedZone.fee_etb;
    }

    const verifiedItems: Array<Record<string, unknown>> = [];
    let subtotal = 0;

    const placeOrderTx = db.transaction(() => {
      const now = new Date().toISOString();
      for (const reqItem of items) {
        const qty = Math.max(1, Math.floor(Number(reqItem.quantity) || 1));
        const prod = db
          .prepare(`SELECT * FROM products WHERE id = ? AND ${getApprovedWhereClause()}`)
          .get(reqItem.product_id, now) as Record<string, unknown> | undefined;
        if (!prod) {
          throw new Error(`Product ID ${reqItem.product_id} is no longer available.`);
        }
        if (Number(prod.stock) < qty) {
          throw new Error(`Insufficient stock for ${String(prod.name_en)}. Available: ${Number(prod.stock)}.`);
        }

        db.prepare('UPDATE products SET stock = stock - ? WHERE id = ?').run(qty, Number(prod.id));
        const unitPrice = Number(prod.price_etb);
        subtotal += unitPrice * qty;
        const images = safeJsonParse<string[]>(String(prod.images_json || '[]'), []);

        verifiedItems.push({
          product_id: Number(prod.id),
          slug: String(prod.slug),
          sku: String(prod.sku),
          name_en: String(prod.name_en),
          name_am: String(prod.name_am),
          price_etb: unitPrice,
          quantity: qty,
          color: reqItem.color || '',
          size: reqItem.size || '',
          image: images[0] || '',
        });
      }

      const orderNumber = `MTV-${new Date().getFullYear().toString().slice(-2)}${String(Math.floor(100000 + Math.random() * 900000))}`;
      const paymentStatus =
        selectedProvider.id === 'cod'
          ? 'Cash on Delivery'
          : selectedProvider.configured
            ? 'Payment Initiated'
            : 'Pending Confirmation (Gateway Not Configured)';

      const initialHistory = [
        {
          status: 'Order Received',
          note: `Order placed via website (${selectedProvider.name}).`,
          timestamp: now,
        },
      ];

      const result = db
        .prepare(
          `INSERT INTO orders (
            order_number, customer_id, customer_name, phone, alt_phone, region, city,
            subcity, woreda, address_detail, instructions, payment_method, payment_status,
            status, subtotal_etb, delivery_fee_etb, total_etb, items_json, status_history_json,
            created_at, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Order Received', ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          orderNumber,
          customerId,
          customer_name.trim(),
          phone.trim(),
          (alt_phone || '').trim(),
          region.trim(),
          city.trim(),
          (subcity || '').trim(),
          (woreda || '').trim(),
          address_detail.trim(),
          (instructions || '').trim(),
          selectedProvider.name,
          paymentStatus,
          subtotal,
          deliveryFee,
          subtotal + deliveryFee,
          JSON.stringify(verifiedItems),
          JSON.stringify(initialHistory),
          now,
          now
        );

      return db.prepare('SELECT * FROM orders WHERE id = ?').get(result.lastInsertRowid) as Record<string, unknown>;
    });

    try {
      const created = placeOrderTx();
      res.status(201).json({ order: mapOrderRow(created) });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to place order.' });
    }
  });

  // Public Secure Order Tracking (requires BOTH order_number AND matching phone)
  app.post('/api/orders/track', (req, res) => {
    const { order_number, phone } = req.body as { order_number?: string; phone?: string };
    if (!order_number?.trim() || !phone?.trim()) {
      res.status(400).json({ error: 'Both Order Number and Phone Number are required.' });
      return;
    }

    const row = db
      .prepare('SELECT * FROM orders WHERE UPPER(order_number) = UPPER(?)')
      .get(order_number.trim()) as Record<string, unknown> | undefined;

    if (!row) {
      res.status(404).json({ error: 'No matching order found. Please verify your Order Number and Phone Number.' });
      return;
    }

    const cleanInput = normalizePhone(phone.trim());
    const cleanStored = normalizePhone(String(row.phone));
    const cleanAlt = normalizePhone(String(row.alt_phone || ''));
    if (cleanInput !== cleanStored && (cleanAlt === '' || cleanInput !== cleanAlt)) {
      res.status(404).json({ error: 'No matching order found. Please verify your Order Number and Phone Number.' });
      return;
    }

    const mapped = mapOrderRow(row);
    res.json({
      order: {
        order_number: mapped.order_number,
        status: mapped.status,
        payment_method: mapped.payment_method,
        payment_status: mapped.payment_status,
        region: mapped.region,
        city: mapped.city,
        subcity: mapped.subcity,
        subtotal_etb: mapped.subtotal_etb,
        delivery_fee_etb: mapped.delivery_fee_etb,
        total_etb: mapped.total_etb,
        items: mapped.items,
        status_history: mapped.status_history,
        created_at: mapped.created_at,
        updated_at: mapped.updated_at,
      },
    });
  });

  // Public Contact Form Submission (with PoW)
  app.post('/api/contact', publicGateFormLimiter, async (req, res) => {
    const startedAt = Date.now();
    if (!consumePowOrFail(req, res)) return;

    const parsed = z
      .object({
        name: z.string().trim().min(1).max(100),
        phone: z.string().trim().min(3).max(40),
        email: z.string().trim().max(120).optional().default(''),
        subject: z.string().trim().max(120).optional().default('General Inquiry'),
        message: z.string().trim().min(1).max(2000),
      })
      .safeParse(req.body);

    if (!parsed.success) {
      res.status(400).json({ error: 'Name, phone number, and message are required.' });
      return;
    }

    const d = parsed.data;
    const now = new Date().toISOString();
    db.prepare('INSERT INTO contact_messages (name, phone, email, subject, message, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)').run(
      d.name,
      d.phone,
      d.email,
      d.subject || 'General Inquiry',
      d.message,
      'New',
      now
    );

    const elapsed = Date.now() - startedAt;
    if (elapsed < 120) await waitMs(120 - elapsed);

    res.status(201).json({
      success: true,
      message: 'Your message has been received by Merkato TV Customer Support.',
    });
  });

  // Customer Auth Routes
  app.post('/api/auth/register', publicAuthLimiter, (req, res) => {
    const parsed = z
      .object({
        name: z.string().trim().min(2).max(100),
        phone: z.string().trim().min(6).max(40),
        email: z.string().trim().max(120).optional().default(''),
        password: z.string().min(6).max(128),
      })
      .safeParse(req.body);

    if (!parsed.success) {
      res.status(400).json({ error: 'Name, phone number, and password (min 6 characters) are required.' });
      return;
    }

    const { name, phone, email, password } = parsed.data;
    const existing = db.prepare('SELECT id FROM customers WHERE phone = ?').get(phone);
    if (existing) {
      res.status(409).json({ error: 'An account with this phone number already exists.' });
      return;
    }

    const now = new Date().toISOString();
    const result = db
      .prepare('INSERT INTO customers (name, phone, email, password_hash, saved_addresses_json, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .run(name, phone, email, hashPassword(password), '[]', now);

    const customerId = Number(result.lastInsertRowid);
    const token = signToken({ sub: customerId, type: 'customer', name });
    res.status(201).json({
      token,
      user: { id: customerId, name, phone, email, saved_addresses: [], created_at: now },
    });
  });

  app.post('/api/auth/login', publicAuthLimiter, (req, res) => {
    const { phone, password } = req.body as { phone?: string; password?: string };
    if (!phone?.trim() || !password) {
      res.status(400).json({ error: 'Phone number and password are required.' });
      return;
    }

    const row = db.prepare('SELECT * FROM customers WHERE phone = ?').get(phone.trim()) as Record<string, unknown> | undefined;
    if (!row || !verifyPassword(password, String(row.password_hash))) {
      res.status(401).json({ error: 'Invalid phone number or password.' });
      return;
    }

    const token = signToken({ sub: Number(row.id), type: 'customer', name: String(row.name) });
    res.json({
      token,
      user: {
        id: Number(row.id),
        name: String(row.name),
        phone: String(row.phone),
        email: String(row.email || ''),
        saved_addresses: safeJsonParse(String(row.saved_addresses_json || '[]'), []),
        created_at: String(row.created_at),
      },
    });
  });

  app.get('/api/auth/me', requireCustomer, (req, res) => {
    const authUser = (req as Request & { authUser: TokenPayload }).authUser;
    const row = db.prepare('SELECT * FROM customers WHERE id = ?').get(authUser.sub) as Record<string, unknown> | undefined;
    if (!row) {
      res.status(404).json({ error: 'Customer not found.' });
      return;
    }
    const orders = db
      .prepare('SELECT * FROM orders WHERE customer_id = ? OR phone = ? ORDER BY id DESC')
      .all(Number(row.id), String(row.phone)) as Record<string, unknown>[];

    res.json({
      user: {
        id: Number(row.id),
        name: String(row.name),
        phone: String(row.phone),
        email: String(row.email || ''),
        saved_addresses: safeJsonParse(String(row.saved_addresses_json || '[]'), []),
        created_at: String(row.created_at),
      },
      orders: orders.map((o) => mapOrderRow(o, false)),
    });
  });

  app.put('/api/auth/profile', requireCustomer, (req, res) => {
    const authUser = (req as Request & { authUser: TokenPayload }).authUser;
    const { name, email, saved_addresses } = req.body as {
      name?: string;
      email?: string;
      saved_addresses?: unknown[];
    };
    const row = db.prepare('SELECT * FROM customers WHERE id = ?').get(authUser.sub) as Record<string, unknown> | undefined;
    if (!row) {
      res.status(404).json({ error: 'Customer not found.' });
      return;
    }
    db.prepare('UPDATE customers SET name = ?, email = ?, saved_addresses_json = ? WHERE id = ?').run(
      name?.trim() || String(row.name),
      email !== undefined ? email.trim() : String(row.email || ''),
      saved_addresses !== undefined ? JSON.stringify(saved_addresses) : String(row.saved_addresses_json || '[]'),
      authUser.sub
    );
    const updated = db.prepare('SELECT * FROM customers WHERE id = ?').get(authUser.sub) as Record<string, unknown>;
    res.json({
      user: {
        id: Number(updated.id),
        name: String(updated.name),
        phone: String(updated.phone),
        email: String(updated.email || ''),
        saved_addresses: safeJsonParse(String(updated.saved_addresses_json || '[]'), []),
        created_at: String(updated.created_at),
      },
    });
  });

  app.put('/api/auth/password', requireCustomer, (req, res) => {
    const authUser = (req as Request & { authUser: TokenPayload }).authUser;
    const { currentPassword, newPassword } = req.body as { currentPassword?: string; newPassword?: string };
    if (!currentPassword || !newPassword || newPassword.length < 6) {
      res.status(400).json({ error: 'Current password and new password (min 6 chars) are required.' });
      return;
    }
    const row = db.prepare('SELECT password_hash FROM customers WHERE id = ?').get(authUser.sub) as
      | { password_hash: string }
      | undefined;
    if (!row || !verifyPassword(currentPassword, row.password_hash)) {
      res.status(401).json({ error: 'Current password is incorrect.' });
      return;
    }
    db.prepare('UPDATE customers SET password_hash = ? WHERE id = ?').run(hashPassword(newPassword), authUser.sub);
    res.json({ success: true });
  });

  // Frontend Hosting (Vite dev middleware or dist/ static build)
  if (!options?.skipVite) {
    if (!isProd) {
      const vite = await createViteServer({
        server: { middlewareMode: true },
        appType: 'spa',
      });

      app.use(async (req, res, next) => {
        if (
          req.method === 'GET' &&
          (req.path === '/admin' || req.path.startsWith('/admin/')) &&
          !req.path.includes('.')
        ) {
          try {
            const adminHtmlPath = path.resolve(process.cwd(), 'admin.html');
            const rawHtml = fs.readFileSync(adminHtmlPath, 'utf-8');
            const html = await vite.transformIndexHtml(req.originalUrl, rawHtml);
            res.status(200).set({ 'Content-Type': 'text/html' }).end(html);
            return;
          } catch (err) {
            vite.ssrFixStacktrace(err as Error);
            next(err);
            return;
          }
        }
        next();
      });

      app.use(vite.middlewares);
    } else {
      const distDir = path.resolve(process.cwd(), 'dist');
      app.use(express.static(distDir));
      app.get(['/admin', '/admin/*'], (_req, res) => {
        const adminFile = path.join(distDir, 'admin.html');
        if (fs.existsSync(adminFile)) {
          res.sendFile(adminFile);
        } else {
          res.status(404).send('Admin build output missing. Run npm run build.');
        }
      });
      app.get('*', (_req, res) => {
        const indexFile = path.join(distDir, 'index.html');
        if (fs.existsSync(indexFile)) {
          res.sendFile(indexFile);
        } else {
          res.status(404).send('Build output missing. Run npm run build.');
        }
      });
    }
  }

  return app;
}

const entryPath = process.argv[1] ? path.resolve(process.argv[1]) : '';
const currentFilePath = path.resolve(fileURLToPath(import.meta.url));
const isDirectEntry =
  process.platform === 'win32'
    ? entryPath.toLowerCase() === currentFilePath.toLowerCase()
    : entryPath === currentFilePath;

if (isDirectEntry && process.env.MERKATO_NO_LISTEN !== '1') {
  const PORT = Number(process.env.PORT) || 3000;
  createApp().then((app) => {
    startDailyBackupScheduler();
    app.listen(PORT, '0.0.0.0', () => {
      console.log(`Merkato TV Shopping server running on http://0.0.0.0:${PORT}`);
    });
  });
}
