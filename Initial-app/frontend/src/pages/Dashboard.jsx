import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, clearSession, getUser } from "../api.js";

const emptyForm = { applicantName: "", amount: "", purpose: "", income: "" };

export default function Dashboard() {
  const navigate = useNavigate();
  const user = getUser();
  const [loans, setLoans] = useState([]);
  const [form, setForm] = useState(emptyForm);
  const [editingId, setEditingId] = useState(null);
  const [error, setError] = useState("");

  async function loadLoans() {
    try {
      setLoans(await api("/loans"));
    } catch (err) {
      if (err.status === 401) return logout(false);
      setError(err.message);
    }
  }

  useEffect(() => {
    loadLoans();
  }, []);

  const onChange = (e) => setForm({ ...form, [e.target.name]: e.target.value });

  async function onSubmit(e) {
    e.preventDefault();
    setError("");
    const body = JSON.stringify({
      ...form,
      amount: Number(form.amount),
      income: Number(form.income)
    });
    try {
      if (editingId) {
        await api(`/loans/${editingId}`, { method: "PUT", body });
      } else {
        await api("/loans", { method: "POST", body });
      }
      setForm(emptyForm);
      setEditingId(null);
      loadLoans();
    } catch (err) {
      setError(err.message);
    }
  }

  function startEdit(loan) {
    setEditingId(loan._id);
    setForm({
      applicantName: loan.applicantName,
      amount: loan.amount,
      purpose: loan.purpose,
      income: loan.income
    });
  }

  function cancelEdit() {
    setEditingId(null);
    setForm(emptyForm);
  }

  async function remove(id) {
    setError("");
    try {
      await api(`/loans/${id}`, { method: "DELETE" });
      loadLoans();
    } catch (err) {
      setError(err.message);
    }
  }

  async function logout(callApi = true) {
    try {
      if (callApi) await api("/auth/logout", { method: "POST" });
    } catch {
      /* token may already be invalid */
    }
    clearSession();
    navigate("/login");
  }

  return (
    <main className="dash">
      <header>
        <div>
          <h1>Loan applications</h1>
          <p className="sub">Signed in as {user?.name}</p>
        </div>
        <button className="ghost" onClick={() => logout()}>
          Log out
        </button>
      </header>

      <section className="panel">
        <h2>{editingId ? "Edit application" : "New application"}</h2>
        <form onSubmit={onSubmit} className="grid">
          <label>
            Applicant name
            <input name="applicantName" value={form.applicantName} onChange={onChange} />
          </label>
          <label>
            Loan amount
            <input name="amount" type="number" value={form.amount} onChange={onChange} />
          </label>
          <label>
            Purpose
            <input name="purpose" value={form.purpose} onChange={onChange} />
          </label>
          <label>
            Monthly income
            <input name="income" type="number" value={form.income} onChange={onChange} />
          </label>
          <div className="actions">
            <button type="submit">{editingId ? "Save changes" : "Add application"}</button>
            {editingId && (
              <button type="button" className="ghost" onClick={cancelEdit}>
                Cancel
              </button>
            )}
          </div>
        </form>
        {error && <p className="error">{error}</p>}
      </section>

      <section className="panel">
        <h2>Your applications</h2>
        {loans.length === 0 ? (
          <p className="empty">No applications yet. Add your first one above.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Applicant</th>
                <th>Amount</th>
                <th>Purpose</th>
                <th>Income</th>
                <th>Status</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {loans.map((loan) => (
                <tr key={loan._id}>
                  <td>{loan.applicantName}</td>
                  <td>{loan.amount}</td>
                  <td>{loan.purpose}</td>
                  <td>{loan.income}</td>
                  <td>
                    <span className={`badge ${loan.status}`}>{loan.status}</span>
                  </td>
                  <td className="row-actions">
                    <button className="ghost" onClick={() => startEdit(loan)}>
                      Edit
                    </button>
                    <button className="danger" onClick={() => remove(loan._id)}>
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </main>
  );
}
