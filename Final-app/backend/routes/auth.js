import express from "express";
import bcrypt from "bcrypt";
import rateLimit from "express-rate-limit";
import User from "../models/User.js";
import { signToken, requireAuth } from "../middleware/auth.js";
import { isNonEmptyString, isValidEmail } from "../middleware/validate.js";

const router = express.Router();

const COOKIE_OPTIONS = {
  httpOnly: true,
  sameSite: "strict",
  secure: true,
  path: "/",
  maxAge: 60 * 60 * 1000
};

// Slow down brute-force attempts on register/login
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: "Too many attempts, please try again later" }
});

// POST /api/auth/register
router.post("/register", authLimiter, async (req, res, next) => {
  try {
    const { name, email, password } = req.body || {};

    if (!isNonEmptyString(name) || !isValidEmail(email) || typeof password !== "string") {
      return res
        .status(400)
        .json({ message: "A valid name, email and password are required" });
    }
    if (password.length < 6 || password.length > 72) {
      return res.status(400).json({ message: "Password must be 6 to 72 characters" });
    }

    const normalizedEmail = email.trim().toLowerCase();

    const existing = await User.findOne({ email: normalizedEmail });
    if (existing) {
      return res.status(400).json({ message: "Email already registered" });
    }

    const hashed = await bcrypt.hash(password, 10);
    const user = await User.create({
      name: name.trim(),
      email: normalizedEmail,
      password: hashed
    });

    res.status(201).json({
      message: "Registration successful",
      user: { id: user._id, name: user.name, email: user.email }
    });
  } catch (err) {
    next(err);
  }
});

// POST /api/auth/login
router.post("/login", authLimiter, async (req, res, next) => {
  try {
    const { email, password } = req.body || {};

    // Type checks stop operator objects such as {"$gt": ""} reaching the query
    if (!isValidEmail(email) || typeof password !== "string") {
      return res.status(400).json({ message: "Email and password are required" });
    }

    const user = await User.findOne({ email: email.trim().toLowerCase() });
    if (!user) {
      return res.status(401).json({ message: "Invalid email or password" });
    }

    const match = await bcrypt.compare(password, user.password);
    if (!match) {
      return res.status(401).json({ message: "Invalid email or password" });
    }

    const token = signToken(user);
    res.cookie("token", token, COOKIE_OPTIONS);
    res.json({
      user: { id: user._id, name: user.name }
    });
  } catch (err) {
    next(err);
  }
});

// GET /api/auth/me - restore session from HttpOnly cookie
router.get("/me", requireAuth, async (req, res, next) => {
  try {
    const user = await User.findOne({ _id: req.user.id }).select("name");
    if (!user) {
      return res.status(401).json({ message: "Unauthorized" });
    }
    res.json({ user: { id: user._id, name: user.name } });
  } catch (err) {
    next(err);
  }
});

// POST /api/auth/logout
router.post("/logout", (req, res) => {
  res.clearCookie("token", {
    httpOnly: true,
    sameSite: "strict",
    secure: true,
    path: "/"
  });
  res.json({ message: "Logged out" });
});

export default router;
