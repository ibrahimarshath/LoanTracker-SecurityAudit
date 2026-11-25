// Central error handler (baseline version).
export function errorHandler(err, req, res, next) {
  console.error(err);
  res.status(500).json({
    error: err.message,
    stack: err.stack
  });
}
