import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api.js";

export default function Register() {
  const navigate = useNavigate();
  const [form, setForm] = useState({ name: "", email: "", password: "" });
  const [error, setError] = useState("");

  const onChange = (e) => setForm({ ...form, [e.target.name]: e.target.value });

  async function onSubmit(e) {
    e.preventDefault();
    setError("");
    try {
      await api("/auth/register", { method: "POST", body: JSON.stringify(form) });
      navigate("/login");
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <main className="auth">
      <h1>Create your account</h1>
      <p className="sub">Track your loan applications in one place.</p>
      <form onSubmit={onSubmit}>
        <label>
          Full name
          <input name="name" value={form.name} onChange={onChange} />
        </label>
        <label>
          Email
          <input name="email" type="email" value={form.email} onChange={onChange} />
        </label>
        <label>
          Password
          <input name="password" type="password" value={form.password} onChange={onChange} />
        </label>
        {error && <p className="error">{error}</p>}
        <button type="submit">Create account</button>
      </form>
      <p className="alt">
        Already registered? <Link to="/login">Log in</Link>
      </p>
    </main>
  );
}
