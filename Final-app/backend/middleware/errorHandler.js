// Central error handler (final version).
// Details are logged on the server only; the client gets a generic message.
export function errorHandler(err, req, res, next) {
  console.error(err);

  if (err.type === "entity.parse.failed") {
    return res.status(400).json({ message: "Invalid JSON in request body" });
  }

  res.status(500).json({ message: "Internal server error" });
}

export function notFoundHandler(req, res) {
  res.status(404).json({ message: "Route not found" });
}
