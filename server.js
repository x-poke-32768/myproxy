const express = require("express");
const helmet = require("helmet");
const cookieSession = require("cookie-session");
const rateLimit = require("express-rate-limit");
const path = require("path");

const app = express();
app.set("trust proxy", 1); // Renderなどのリバースプロキシ環境でSecure Cookieを使う
const PORT = process.env.PORT || 3000;
const PASSWORD = process.env.APP_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;
const ALLOWED_HOSTS = (process.env.ALLOWED_HOSTS || "example.com,www.example.com")
  .split(",").map(s => s.trim().toLowerCase()).filter(Boolean);

if (!PASSWORD || !SESSION_SECRET) {
  console.error("Set APP_PASSWORD and SESSION_SECRET environment variables.");
  process.exit(1);
}

app.disable("x-powered-by");
app.use(helmet({
  // External pages are shown in an iframe. CSP limits the frame sources.
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'"],
      imgSrc: ["'self'", "data:", "https:"],
      frameSrc: ALLOWED_HOSTS.map(host => `https://${host}`),
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      frameAncestors: ["'self'"]
    }
  },
  // Do not set X-Frame-Options: DENY on this app; the destination controls
  // whether it permits embedding.
  xFrameOptions: false
}));

app.use(express.urlencoded({ extended: false, limit: "10kb" }));
app.use(cookieSession({
  name: "myproxy_session",
  keys: [SESSION_SECRET],
  httpOnly: true,
  sameSite: "lax",
  secure: process.env.NODE_ENV === "production",
  maxAge: 2 * 60 * 60 * 1000
}));

const loginLimiter = rateLimit({
  windowMs: 15 *  60 * 1000,
  limit: 8,
  standardHeaders: "draft-7",
  legacyHeaders: false
});

app.get("/api/status", (req, res) => {
  res.json({ loggedIn: req.session && req.session.loggedIn === true });
});

app.post("/login", loginLimiter, (req, res) => {
  const supplied = String(req.body.password || "");
  if (supplied.length > 200 || supplied !== PASSWORD) {
    return res.status(401).send("パスワードが違います。<a href='/'>戻る</a>");
  }
  req.session = { loggedIn: true };
  res.redirect("/");
});

app.post("/logout", (req, res) => {
  req.session = null;
  res.redirect("/");
});

function requireLogin(req, res, next) {
  if (req.session && req.session.loggedIn === true) return next();
  return res.status(401).json({ error: "ログインしてください。" });
}

app.get("/api/allowed-hosts", requireLogin, (req, res) => {
  res.json({ hosts: ALLOWED_HOSTS });
});

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});


app.listen(PORT, () => console.log(`myproxy listening on ${PORT}`));
