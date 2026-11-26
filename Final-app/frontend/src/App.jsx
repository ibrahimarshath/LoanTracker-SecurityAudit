import { useEffect, useState } from "react";
import { Routes, Route, Navigate } from "react-router-dom";
import Login from "./pages/Login.jsx";
import Register from "./pages/Register.jsx";
import Dashboard from "./pages/Dashboard.jsx";
import { fetchSession, getUser } from "./api.js";

function Protected({ children }) {
  const [status, setStatus] = useState(() => (getUser() ? "authed" : "checking"));

  useEffect(() => {
    if (status !== "checking") return;
    let active = true;
    fetchSession().then((user) => {
      if (active) setStatus(user ? "authed" : "guest");
    });
    return () => {
      active = false;
    };
  }, [status]);

  if (status === "checking") return null;
  return status === "authed" ? children : <Navigate to="/login" replace />;
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/register" element={<Register />} />
      <Route
        path="/"
        element={
          <Protected>
            <Dashboard />
          </Protected>
        }
      />
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
