import { useState } from 'react';
import { apiRequest, storeAuth } from '../api/client';

export default function AuthView({ health, onAuthSuccess }) {
  const [mode, setMode] = useState('login');
  const [form, setForm] = useState({
    username: '',
    email: '',
    fullName: '',
    password: '',
    confirmPassword: '',
  });
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleChange = (e) => {
    setForm((prev) => ({ ...prev, [e.target.name]: e.target.value }));
    setError('');
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');

    if (!form.username.trim() || !form.password) {
      setError('Username and password are required.');
      return;
    }

    if (mode === 'register') {
      if (form.username.trim().length < 3) {
        setError('Username must be at least 3 characters.');
        return;
      }
      if (!form.email.includes('@')) {
        setError('Please enter a valid email address.');
        return;
      }
      if (form.fullName.trim().length < 2) {
        setError('Full name must be at least 2 characters.');
        return;
      }
      if (form.password.length < 8) {
        setError('Password must be at least 8 characters.');
        return;
      }
      if (form.password !== form.confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
    }

    setSubmitting(true);
    try {
      const endpoint = mode === 'login' ? '/api/auth/login' : '/api/auth/register';
      const payload =
        mode === 'login'
          ? { username: form.username.trim(), password: form.password }
          : {
              username: form.username.trim(),
              email: form.email.trim(),
              fullName: form.fullName.trim(),
              password: form.password,
            };

      const data = await apiRequest(endpoint, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      storeAuth(data.token, data.user);
      onAuthSuccess(data.user);
    } catch (err) {
      setError(err.message || 'Authentication failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="auth-shell">
      <div className="auth-card">
        <div className="auth-brand">
          <div className="brand-shield">CT</div>
          <div>
            <span className="eyebrow">Unidirectional IP Threat Detection</span>
            <h1>CyberShield AI</h1>
          </div>
        </div>

        <div className="auth-tabs">
          <button
            type="button"
            className={mode === 'login' ? 'tab-btn active' : 'tab-btn'}
            onClick={() => {
              setMode('login');
              setError('');
            }}
          >
            Sign In
          </button>
          <button
            type="button"
            className={mode === 'register' ? 'tab-btn active' : 'tab-btn'}
            onClick={() => {
              setMode('register');
              setError('');
            }}
          >
            Register Account
          </button>
        </div>

        {error && <div className="alert-banner error">{error}</div>}

        <form onSubmit={handleSubmit} className="auth-form">
          <div className="field">
            <label htmlFor="username">Username</label>
            <input
              id="username"
              name="username"
              value={form.username}
              onChange={handleChange}
              placeholder="e.g. sec_analyst"
              autoComplete="username"
              required
            />
          </div>

          {mode === 'register' && (
            <>
              <div className="field">
                <label htmlFor="fullName">Full Name</label>
                <input
                  id="fullName"
                  name="fullName"
                  value={form.fullName}
                  onChange={handleChange}
                  placeholder="Security Analyst Name"
                  required
                />
              </div>
              <div className="field">
                <label htmlFor="email">Email Address</label>
                <input
                  id="email"
                  name="email"
                  type="email"
                  value={form.email}
                  onChange={handleChange}
                  placeholder="analyst@organization.com"
                  required
                />
              </div>
            </>
          )}

          <div className="field">
            <label htmlFor="password">Password</label>
            <input
              id="password"
              name="password"
              type="password"
              value={form.password}
              onChange={handleChange}
              placeholder={mode === 'register' ? 'Minimum 8 characters' : 'Enter your password'}
              autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
              required
            />
          </div>

          {mode === 'register' && (
            <div className="field">
              <label htmlFor="confirmPassword">Confirm Password</label>
              <input
                id="confirmPassword"
                name="confirmPassword"
                type="password"
                value={form.confirmPassword}
                onChange={handleChange}
                placeholder="Re-enter password"
                required
              />
            </div>
          )}

          <button type="submit" className="btn btn-primary full-width" disabled={submitting}>
            {submitting
              ? 'Authenticating...'
              : mode === 'login'
              ? 'Sign In to SOC Console'
              : 'Create Account'}
          </button>
        </form>

        <div className="auth-footer">
          <p className="muted small">
            First registered account is provisioned as <strong>ADMIN</strong>; subsequent registrations receive <strong>ANALYST</strong> role.
          </p>
          {health && (
            <div className="health-inline">
              <span className={`dot ${health.database === 'CONNECTED' ? 'green' : 'amber'}`} />
              <span>
                Backend: {health.status} &bull; MySQL: {health.database}
              </span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
