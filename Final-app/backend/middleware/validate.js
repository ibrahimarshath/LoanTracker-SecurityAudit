// Small validation helpers (no external dependency).

const MAX_TEXT = 100;

export function isNonEmptyString(value, max = MAX_TEXT) {
  return typeof value === "string" && value.trim().length > 0 && value.trim().length <= max;
}

export function isPositiveNumber(value) {
  return typeof value === "number" && Number.isFinite(value) && value > 0 && value < 1e12;
}

export function isValidEmail(value) {
  return (
    typeof value === "string" &&
    value.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)
  );
}

// Validates loan fields. Only these four fields are ever accepted from the client.
// With partial = true (updates), missing fields are skipped but present ones are checked.
export function validateLoanInput(body, { partial = false } = {}) {
  const errors = [];
  const data = {};
  const source = body && typeof body === "object" ? body : {};

  const rules = [
    ["applicantName", (v) => isNonEmptyString(v), "applicantName must be a non-empty text value"],
    ["amount", isPositiveNumber, "amount must be a positive number"],
    ["purpose", (v) => isNonEmptyString(v, 200), "purpose must be a non-empty text value"],
    ["income", isPositiveNumber, "income must be a positive number"]
  ];

  for (const [field, check, message] of rules) {
    const value = source[field];
    if (value === undefined) {
      if (!partial) errors.push(`${field} is required`);
      continue;
    }
    if (!check(value)) {
      errors.push(message);
      continue;
    }
    data[field] = typeof value === "string" ? value.trim() : value;
  }

  return { errors, data };
}
