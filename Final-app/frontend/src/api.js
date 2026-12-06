const BASE_URL = import.meta.env.VITE_API_BASE_URL || "http://localhost:5001/api";

// Keep only non-sensitive display metadata in memory (JWT lives in an HttpOnly cookie).
let currentUser = null;

export function setUser(user) {
  currentUser = user || null;
}

export function clearSession() {
  currentUser = null;
}

export function getUser() {
  return currentUser;
}

export async function fetchSession() {
  try {
    const data = await api("/auth/me");
    currentUser = data.user || null;
    return currentUser;
  } catch {
    currentUser = null;
    return null;
  }
}

export async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...options.headers };

  const res = await fetch(`${BASE_URL}${path}`, {
    ...options,
    credentials: "include",
    headers
  });
  const data = await res.json().catch(() => ({}));

  if (!res.ok) {
    const error = new Error(data.message || data.error || "Request failed");
    error.status = res.status;
    throw error;
  }
  return data;
}
