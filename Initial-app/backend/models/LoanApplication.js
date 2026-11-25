import mongoose from "mongoose";

const loanSchema = new mongoose.Schema(
  {
    applicantName: { type: String, required: true, trim: true },
    amount: { type: Number, required: true },
    purpose: { type: String, required: true, trim: true },
    income: { type: Number, required: true },
    status: {
      type: String,
      enum: ["pending", "approved", "rejected"],
      default: "pending"
    },
    createdBy: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true
    }
  },
  { timestamps: true }
);

export default mongoose.model("LoanApplication", loanSchema);
