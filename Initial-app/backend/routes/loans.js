import express from "express";
import LoanApplication from "../models/LoanApplication.js";
import { requireAuth } from "../middleware/auth.js";

const router = express.Router();

// All loan routes require a logged-in user
router.use(requireAuth);

// GET /api/loans  - list the logged-in user's applications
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

// GET /api/loans/:id
router.get("/:id", async (req, res, next) => {
  try {
    const loan = await LoanApplication.findById(req.params.id);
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
    const { applicantName, amount, purpose, income } = req.body;

    if (!applicantName || !amount || !purpose || !income) {
      return res
        .status(400)
        .json({ message: "applicantName, amount, purpose and income are required" });
    }

    req.body.createdBy = req.user.id;
    const loan = await LoanApplication.create(req.body);
    res.status(201).json(loan);
  } catch (err) {
    next(err);
  }
});

// PUT /api/loans/:id
router.put("/:id", async (req, res, next) => {
  try {
    const loan = await LoanApplication.findByIdAndUpdate(req.params.id, req.body, {
      new: true,
      runValidators: true
    });
    if (!loan) {
      return res.status(404).json({ message: "Loan not found" });
    }
    res.json(loan);
  } catch (err) {
    next(err);
  }
});

// DELETE /api/loans/:id
router.delete("/:id", async (req, res, next) => {
  try {
    const loan = await LoanApplication.findByIdAndDelete(req.params.id);
    if (!loan) {
      return res.status(404).json({ message: "Loan not found" });
    }
    res.json({ message: "Loan deleted" });
  } catch (err) {
    next(err);
  }
});

export default router;
