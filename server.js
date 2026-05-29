/**
 * VOGE Production Backend Infrastructure
 * Integrated Architecture: Express + Prisma ORM + JWT Security
 *
 * Fixes applied:
 *  1. Removed unused `crypto` import
 *  2. DELETE /api/v1/cart bare route moved BEFORE /:productId to prevent shadowing
 *  3. Removed `mode: 'insensitive'` from SQLite product search (unsupported by adapter)
 *  4. Order total rounded to 2 decimal places to prevent float drift
 *  5. SIGINT handler added alongside SIGTERM for graceful shutdown in dev
 *  6. JWT id coerced to Number centrally in authenticateToken
 *  7. productId coerced via toInt() on all cart routes
 *  8. CORS explicitly allows Authorization header
 */

const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const compression = require('compression');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { PrismaClient } = require('@prisma/client');
const { PrismaBetterSqlite3 } = require('@prisma/adapter-better-sqlite3');
const Database = require('better-sqlite3');

const db = new Database('./dev.db');
const adapter = new PrismaBetterSqlite3(db);
const prisma = new PrismaClient({ adapter });
const app = express();

// ── ENVIRONMENT CONFIGURATION ─────────────────────────────────────────────
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'voge_production_workspace_secret_98374';
const IS_PRODUCTION = process.env.NODE_ENV === 'production';

// ── MIDDLEWARE ────────────────────────────────────────────────────────────
app.use(helmet({
  contentSecurityPolicy: IS_PRODUCTION ? undefined : false,
  crossOriginEmbedderPolicy: false,
}));
app.use(compression());
app.use(cors({
  origin: IS_PRODUCTION ? process.env.ALLOWED_ORIGIN : '*',
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  // FIX 8: Authorization must be explicitly allowed or the browser's preflight
  // blocks the token before authenticateToken ever sees it.
  allowedHeaders: ['Content-Type', 'Authorization'],
}));
app.use(express.json({ limit: '10kb' }));

// Rate limiters
const authRateLimiter = rateLimit({ windowMs: 60 * 1000, max: 15 });
app.use('/api/', rateLimit({ windowMs: 15 * 60 * 1000, max: 200 }));

// ── UTILITIES ─────────────────────────────────────────────────────────────
const catchAsync = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);

class AppError extends Error {
  constructor(message, statusCode) {
    super(message);
    this.statusCode = statusCode;
    this.success = false;
  }
}

/**
 * Safely coerce any value to a positive integer.
 * JWT deserialization and the better-sqlite3 adapter can return IDs as strings
 * or BigInt. Normalising here prevents composite-key type mismatches in Prisma.
 */
const toInt = (val) => {
  const n = Number(val);
  if (!Number.isInteger(n) || n <= 0) return null;
  return n;
};

// ── AUTH MIDDLEWARE ───────────────────────────────────────────────────────
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];

  if (!authHeader) {
    console.log('[AUTH DEBUG]: Authorization header is missing.');
    return next(new AppError('Authorization header required', 401));
  }

  const token = authHeader.split(' ')[1];
  if (!token) {
    return next(new AppError('Token not found in header', 401));
  }

  jwt.verify(token, JWT_SECRET, (err, decodedUser) => {
    if (err) {
      console.log(`[AUTH DEBUG]: Token verification failed: ${err.message}`);
      return next(new AppError('Invalid or expired workspace token', 403));
    }

    // FIX 6: Coerce id to Number centrally. JWT payload values survive
    // serialisation as their JSON types, but SQLite BigInt IDs can round-trip
    // as strings through some adapter versions. All downstream routes receive
    // a consistent plain integer without needing per-route conversion.
    req.user = { ...decodedUser, id: Number(decodedUser.id) };
    next();
  });
};

// ── AUTH ENDPOINTS ────────────────────────────────────────────────────────
app.post(
  '/api/v1/auth/register',
  authRateLimiter,
  catchAsync(async (req, res, next) => {
    const { email, password, name } = req.body;

    if (!email || !password) {
      return next(new AppError('Email and password are required', 400));
    }
    if (password.length < 8) {
      return next(new AppError('Password must be at least 8 characters', 400));
    }

    const existing = await prisma.user.findUnique({
      where: { email: email.toLowerCase().trim() },
    });
    if (existing) {
      return next(new AppError('Email already in use', 409));
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const user = await prisma.user.create({
      data: {
        email: email.toLowerCase().trim(),
        passwordHash,
        name: name || '',
      },
    });

    const token = jwt.sign(
      { id: user.id, email: user.email },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.status(201).json({ success: true, token });
  })
);

app.post(
  '/api/v1/auth/login',
  authRateLimiter,
  catchAsync(async (req, res, next) => {
    const { email, password } = req.body;

    if (!email || !password) {
      return next(new AppError('Email and password are required', 400));
    }

    const user = await prisma.user.findUnique({
      where: { email: email.toLowerCase().trim() },
    });

    if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
      return next(new AppError('Invalid credentials', 401));
    }

    const token = jwt.sign(
      { id: user.id, email: user.email },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.json({ success: true, token });
  })
);

// ── PRODUCT ENDPOINTS ─────────────────────────────────────────────────────
app.get(
  '/api/v1/products',
  catchAsync(async (req, res) => {
    const { page = 1, limit = 20, search } = req.query;
    const skip = (Number(page) - 1) * Number(limit);

    // FIX 3: `mode: 'insensitive'` is a PostgreSQL-only Prisma option and
    // throws a runtime error with the SQLite adapter. SQLite's LIKE operator
    // is already case-insensitive for ASCII characters, so the `contains`
    // filter works correctly without it.
    const where = search
      ? { name: { contains: search } }
      : {};

    const [products, total] = await Promise.all([
      prisma.product.findMany({
        where,
        skip,
        take: Number(limit),
        orderBy: { createdAt: 'desc' },
      }),
      prisma.product.count({ where }),
    ]);

    res.json({
      success: true,
      products,
      total,
      page: Number(page),
      limit: Number(limit),
    });
  })
);

app.get(
  '/api/v1/products/:id',
  catchAsync(async (req, res, next) => {
    const productId = toInt(req.params.id);
    if (!productId) return next(new AppError('Invalid product ID', 400));

    const product = await prisma.product.findUnique({ where: { id: productId } });
    if (!product) return next(new AppError('Product not found', 404));

    res.json({ success: true, product });
  })
);

// ── CART ENDPOINTS ────────────────────────────────────────────────────────

// GET /api/v1/cart — fetch the authenticated user's cart
app.get(
  '/api/v1/cart',
  authenticateToken,
  catchAsync(async (req, res, next) => {
    const userId = toInt(req.user.id);
    if (!userId) return next(new AppError('Invalid token payload', 401));

    const cart = await prisma.cartItem.findMany({
      where: { userId },
      include: { product: true },
    });

    res.json({ success: true, cart });
  })
);

// POST /api/v1/cart — add or increment an item in the cart
app.post(
  '/api/v1/cart',
  authenticateToken,
  catchAsync(async (req, res, next) => {
    const userId = toInt(req.user.id);
    if (!userId) return next(new AppError('Invalid token payload', 401));

    // FIX 7: productId from the request body is a JSON number but the SQLite
    // adapter may coerce it to a string during composite-key lookup. toInt()
    // normalises the type before it reaches the userId_productId where clause.
    const productId = toInt(req.body.productId);
    if (!productId) return next(new AppError('Valid productId is required', 400));

    const qty = Number(req.body.qty) || 1;
    if (!Number.isInteger(qty) || qty < 1) {
      return next(new AppError('qty must be a positive integer', 400));
    }

    const product = await prisma.product.findUnique({ where: { id: productId } });
    if (!product) return next(new AppError('Product not found', 404));

    await prisma.cartItem.upsert({
      where: { userId_productId: { userId, productId } },
      update: { quantity: { increment: qty } },
      create: { userId, productId, quantity: qty },
    });

    res.json({ success: true, message: 'Cart updated' });
  })
);

// PATCH /api/v1/cart/:productId — set an item's quantity explicitly
app.patch(
  '/api/v1/cart/:productId',
  authenticateToken,
  catchAsync(async (req, res, next) => {
    const userId = toInt(req.user.id);
    if (!userId) return next(new AppError('Invalid token payload', 401));

    const productId = toInt(req.params.productId);
    if (!productId) return next(new AppError('Invalid product ID', 400));

    const quantity = Number(req.body.quantity);
    if (!Number.isInteger(quantity) || quantity < 0) {
      return next(new AppError('quantity must be a non-negative integer', 400));
    }

    if (quantity === 0) {
      await prisma.cartItem.deleteMany({ where: { userId, productId } });
      return res.json({ success: true, message: 'Item removed from cart' });
    }

    await prisma.cartItem.upsert({
      where: { userId_productId: { userId, productId } },
      update: { quantity },
      create: { userId, productId, quantity },
    });

    res.json({ success: true, message: 'Cart updated' });
  })
);

// FIX 2: DELETE bare /api/v1/cart MUST be registered before /:productId.
// Express matches routes in declaration order. If /:productId comes first,
// DELETE /api/v1/cart matches it with productId = undefined, toInt() returns
// null, and the response is a 400 instead of clearing the cart.

// DELETE /api/v1/cart — clear the entire cart
app.delete(
  '/api/v1/cart',
  authenticateToken,
  catchAsync(async (req, res, next) => {
    const userId = toInt(req.user.id);
    if (!userId) return next(new AppError('Invalid token payload', 401));

    await prisma.cartItem.deleteMany({ where: { userId } });
    res.json({ success: true, message: 'Cart cleared' });
  })
);

// DELETE /api/v1/cart/:productId — remove a specific item
app.delete(
  '/api/v1/cart/:productId',
  authenticateToken,
  catchAsync(async (req, res, next) => {
    const userId = toInt(req.user.id);
    if (!userId) return next(new AppError('Invalid token payload', 401));

    const productId = toInt(req.params.productId);
    if (!productId) return next(new AppError('Invalid product ID', 400));

    await prisma.cartItem.deleteMany({ where: { userId, productId } });
    res.json({ success: true, message: 'Item removed from cart' });
  })
);

// ── ORDER ENDPOINTS ───────────────────────────────────────────────────────

// POST /api/v1/orders — checkout: create an order from the cart atomically
app.post(
  '/api/v1/orders',
  authenticateToken,
  catchAsync(async (req, res, next) => {
    const userId = toInt(req.user.id);
    if (!userId) return next(new AppError('Invalid token payload', 401));

    const cartItems = await prisma.cartItem.findMany({
      where: { userId },
      include: { product: true },
    });

    if (!cartItems.length) {
      return next(new AppError('Cart is empty', 400));
    }

    // FIX 4: Floating-point multiplication (e.g. 9.99 * 3) can produce values
    // like 29.970000000000002. Round to 2 decimal places before storing.
    const total = parseFloat(
      cartItems
        .reduce((sum, item) => sum + item.product.price * item.quantity, 0)
        .toFixed(2)
    );

    const order = await prisma.$transaction(async (tx) => {
      const newOrder = await tx.order.create({
        data: {
          userId,
          total,
          status: 'pending',
          items: {
            create: cartItems.map((item) => ({
              productId: item.productId,
              quantity: item.quantity,
              price: item.product.price,
            })),
          },
        },
        include: { items: { include: { product: true } } },
      });
      // Clear cart inside the same transaction so it rolls back if order fails
      await tx.cartItem.deleteMany({ where: { userId } });
      return newOrder;
    });

    res.status(201).json({ success: true, order });
  })
);

// GET /api/v1/orders — fetch order history for the authenticated user
app.get(
  '/api/v1/orders',
  authenticateToken,
  catchAsync(async (req, res, next) => {
    const userId = toInt(req.user.id);
    if (!userId) return next(new AppError('Invalid token payload', 401));

    const orders = await prisma.order.findMany({
      where: { userId },
      include: { items: { include: { product: true } } },
      orderBy: { createdAt: 'desc' },
    });

    res.json({ success: true, orders });
  })
);

// ── HEALTH CHECK ──────────────────────────────────────────────────────────
app.get('/health', (req, res) => {
  res.json({ success: true, status: 'ok', timestamp: new Date().toISOString() });
});

// ── 404 HANDLER ───────────────────────────────────────────────────────────
app.use((req, res) => {
  res.status(404).json({
    success: false,
    message: `Route ${req.originalUrl} not found`,
  });
});

// ── GLOBAL ERROR HANDLER ──────────────────────────────────────────────────
app.use((err, req, res, next) => {
  const statusCode = err.statusCode || 500;
  // Never leak internal error details to the client in production
  const message =
    IS_PRODUCTION && statusCode === 500
      ? 'An unexpected error occurred'
      : err.message;

  console.error(`[SYSTEM ERROR] ${statusCode} — ${err.message}`);
  res.status(statusCode).json({ success: false, message });
});

// ── GRACEFUL SHUTDOWN ─────────────────────────────────────────────────────
// FIX 5: Handle both SIGTERM (production process managers like PM2/Docker)
// and SIGINT (Ctrl+C in development). Without SIGINT, the SQLite connection
// is never closed cleanly during local development, risking data corruption.
const shutdown = async (signal) => {
  console.log(`[SHUTDOWN]: ${signal} received. Closing Prisma and DB.`);
  await prisma.$disconnect();
  db.close();
  process.exit(0);
};

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

// ── START ─────────────────────────────────────────────────────────────────
app.listen(PORT, () =>
  console.log(
    `[SERVER]: Running on port ${PORT} (${IS_PRODUCTION ? 'production' : 'development'})`
  )
);
