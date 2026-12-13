import express from "express";
import session from "express-session";
import { RedisStore } from "connect-redis";
import { createClient } from "redis";
import helmet from "helmet";
import { rateLimit } from "express-rate-limit";
import crypto from "node:crypto";

const required = [
  "META_APP_ID",
  "META_APP_SECRET",
  "META_CONFIG_ID",
  "META_API_VERSION",
  "PUBLIC_BASE_URL",
  "SESSION_SECRET",
  "REDIS_URL",
];

for (const name of required) {
  if (!process.env[name]) {
    throw new Error(`Missing environment variable: ${name}`);
  }
}

const baseUrl = process.env.PUBLIC_BASE_URL.replace(/\/+$/, "");

if (!baseUrl.startsWith("https://")) {
  throw new Error("PUBLIC_BASE_URL must use HTTPS.");
}

const callbackUrl = `${baseUrl}/auth/instagram/callback`;
const app = express();

app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(helmet());

const redisClient = createClient({ url: process.env.REDIS_URL });

redisClient.on("error", (err) => {
  // Do not log connection URLs or credentials.
  console.error("Redis connection error:", err.message);
});

await redisClient.connect();
console.log("Connected to Redis");

app.use(
  session({
    name: "__Host-ig_session",
    store: new RedisStore({
      client: redisClient,
      prefix: "instagram-oauth:",
      ttl: 600,
    }),
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      secure: true,
      sameSite: "lax",
      path: "/",
      maxAge: 10 * 60 * 1000,
    },
  })
);

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: "draft-8",
  legacyHeaders: false,
});

app.get("/", (_req, res) => {
  res.type("html").send(
    '<p>Service is running.</p><a href="/auth/instagram">Connect Instagram</a>'
  );
});

app.get("/auth/instagram", loginLimiter, (req, res, next) => {
  req.session.oauthState = crypto.randomBytes(32).toString("hex");

  // Persist the session before redirecting to Meta.
  req.session.save((err) => {
    if (err) return next(err);

    const authorizeUrl = new URL(
      `https://www.facebook.com/${process.env.META_API_VERSION}/dialog/oauth`
    );

    authorizeUrl.search = new URLSearchParams({
      client_id: process.env.META_APP_ID,
      redirect_uri: callbackUrl,
      response_type: "code",
      config_id: process.env.META_CONFIG_ID,
      state: req.session.oauthState,
      override_default_response_type: "true",
    }).toString();

    res.redirect(authorizeUrl.toString());
  });
});

app.get("/auth/instagram/callback", loginLimiter, async (req, res) => {
  const { code, state, error } = req.query;
  const expectedState = req.session.oauthState;

  if (typeof state !== "string") {
    console.warn("Instagram OAuth callback: state missing");
    return res.status(400).send("Login could not be verified. Start again from the app.");
  }

  if (typeof expectedState !== "string") {
    console.warn("Instagram OAuth callback: saved session state missing");
    return res.status(400).send("Login could not be verified. Start again from the app.");
  }

  const received = Buffer.from(state);
  const expected = Buffer.from(expectedState);

  if (
    received.length !== expected.length ||
    !crypto.timingSafeEqual(received, expected)
  ) {
    console.warn("Instagram OAuth callback: state mismatch");
    return res.status(400).send("Login could not be verified. Start again from the app.");
  }

  // Clear the one-time state before processing the callback.
  delete req.session.oauthState;

  try {
    await new Promise((resolve, reject) => {
      req.session.save((err) => (err ? reject(err) : resolve()));
    });
  } catch (err) {
    console.error("Could not save OAuth session:", err.message);
    return res.status(500).send("Login could not be completed.");
  }

  if (error) {
    return res.status(400).send("Instagram login was canceled or could not be completed.");
  }

  if (typeof code !== "string") {
    return res.status(400).send("Login response did not include an authorization code.");
  }

  try {
    const tokenUrl = new URL(
      `https://graph.facebook.com/${process.env.META_API_VERSION}/oauth/access_token`
    );

    tokenUrl.search = new URLSearchParams({
      client_id: process.env.META_APP_ID,
      client_secret: process.env.META_APP_SECRET,
      redirect_uri: callbackUrl,
      code,
    }).toString();

    const response = await fetch(tokenUrl, {
      signal: AbortSignal.timeout(10_000),
    });

    const result = await response.json();

    if (!response.ok || typeof result.access_token !== "string") {
      // Do not log the response body; it may contain sensitive information.
      console.error("Meta token exchange failed; HTTP status:", response.status);
      return res.status(502).send("Login could not be completed.");
    }

    // TODO: Store the access token securely, encrypted at rest, and associate
    // it with the authenticated user. Do not return it to the browser or log it.
    return res
      .status(501)
      .send("Login succeeded, but secure token storage is not configured.");
  } catch (err) {
    console.error("OAuth callback error:", err.message);
    return res.status(502).send("Login could not be completed.");
  }
});

app.use((err, _req, res, _next) => {
  console.error("Server error:", err.message);
  res.status(500).send("Server error.");
});

const port = process.env.PORT || 3000;

app.listen(port, "0.0.0.0", () => {
  console.log(`Server listening on port ${port}`);
});
