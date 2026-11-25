import express from "express";
import mongoose from "mongoose";
import LoanApplication from "../models/LoanApplication.js";
import { requireAuth } from "../middleware/auth.js";
import { validateLoanInput } from "../middleware/validate.js";

const router = express.Router();

// All loan routes require a logged-in user
router.use(requireAuth);

// Reject malformed ids before they reach the database
function checkId(req, res, next) {
  if (!mongoose.isValidObjectId(req.params.id)) {
    return res.status(404).json({ message: "Loan not found" });
  }
  next();
}

// GET /api/loans - the logged-in user's applications only
router.get("/", async (req, res, next) => {
  try {
    const loans = await LoanApplication.find({ createdBy: req.user.id }).sort({
      createdAt: -1
    });
    res.json(loans);
  } catch (err) {
    next(err);
  }
});

// GET /api/loans/:id - owner only
router.get("/:id", checkId, async (req, res, next) => {
  try {
    const loan = await LoanApplication.findOne({
      _id: req.params.id,
      createdBy: req.user.id
    });
    if (!loan) {
      return res.status(404).json({ message: "Loan not found" });
    }
    res.json(loan);
  } catch (err) {
    next(err);
  }
});

// POST /api/loans
router.post("/", async (req, res, next) => {
  try {
    const { errors, data } = validateLoanInput(req.body);
    if (errors.length > 0) {
      return res.status(400).json({ message: errors.join(", ") });
    }

    // Only allowlisted fields are stored; status always starts as "pending"
    const loan = await LoanApplication.create({
      applicantName: data.applicantName,
      amount: data.amount,
      purpose: data.purpose,
      income: data.income,
      createdBy: req.user.id
    });
    res.status(201).json(loan);
  } catch (err) {
    next(err);
  }
});

// PUT /api/loans/:id - owner only, allowlisted fields only
router.put("/:id", checkId, async (req, res, next) => {
  try {
    const { errors, data } = validateLoanInput(req.body, { partial: true });
    if (errors.length > 0) {
      return res.status(400).json({ message: errors.join(", ") });
    }

    const loan = await LoanApplication.findOneAndUpdate(
      { _id: req.params.id, createdBy: req.user.id },
      { $set: data },
      { new: true, runValidators: true }
    );
    if (!loan) {
      return res.status(404).json({ message: "Loan not found" });
    }
    res.json(loan);
  } catch (err) {
    next(err);
  }
});

// DELETE /api/loans/:id - owner only
router.delete("/:id", checkId, async (req, res, next) => {
  try {
    const loan = await LoanApplication.findOneAndDelete({
      _id: req.params.id,
      createdBy: req.user.id
    });
    if (!loan) {
      return res.status(404).json({ message: "Loan not found" });
    }
    res.json({ message: "Loan deleted" });
  } catch (err) {
    next(err);
  }
});

export default router;
