import { useState, type FormEvent } from 'react';
import { Lock } from 'lucide-react';
import { apiFetch, type Role, type SessionUser } from '../lib/api';
import { generateUserKeyPairAndWrap } from '../lib/crypto';

interface AuthPanelProps {
  onAuthenticated: (user: SessionUser, token: string) => void;
  title?: string;
}

export function AuthPanel({ onAuthenticated, title = 'Private Vault Access' }: AuthPanelProps) {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<'CLIENT' | 'CREATOR'>('CLIENT');
  const [totpCode, setTotpCode] = useState('');
  const [mfaPrompt, setMfaPrompt] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);

    try {
      if (mode === 'register') {
        const keys = await generateUserKeyPairAndWrap(password);
        const data = await apiFetch<{ user: SessionUser; token: string }>('/api/auth/register', {
          method: 'POST',
          body: JSON.stringify({
            email,
            name,
            password,
            role: role as Role,
            ...keys,
          }),
        });
        onAuthenticated(data.user, data.token);
      } else {
        const data = await apiFetch<{
          mfaRequired?: boolean;
          user?: SessionUser;
          token?: string;
        }>('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({
            email,
            password,
            totpCode: totpCode.trim() || undefined,
          }),
        });
        if (data.mfaRequired) {
          setMfaPrompt(true);
          setLoading(false);
          return;
        }
        if (data.user && data.token) {
          onAuthenticated(data.user, data.token);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="rounded-lg border border-white/12 bg-[#141418] p-6 sm:p-8">
      <div className="mb-6 flex items-center justify-between border-b border-white/10 pb-4">
        <h2 className="font-serif text-2xl font-medium text-[#F4F1EA]">{title}</h2>
        <div className="flex items-center gap-1 rounded-md bg-[#0B0B0D] p-1">
          <button
            type="button"
            onClick={() => {
              setMode('login');
              setError(null);
            }}
            className={`rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
              mode === 'login'
                ? 'bg-[#1F1F25] text-[#F4F1EA]'
                : 'text-[#A8A49B] hover:text-[#F4F1EA]'
            }`}
          >
            Sign In
          </button>
          <button
            type="button"
            onClick={() => {
              setMode('register');
              setMfaPrompt(false);
              setError(null);
            }}
            className={`rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
              mode === 'register'
                ? 'bg-[#1F1F25] text-[#F4F1EA]'
                : 'text-[#A8A49B] hover:text-[#F4F1EA]'
            }`}
          >
            Create Account
          </button>
        </div>
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        {mode === 'register' && (
          <>
            <div>
              <label className="mb-1.5 block text-xs text-[#A8A49B]" htmlFor="auth-name">
                Full Name or Studio Name
              </label>
              <input
                id="auth-name"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Maison Camille"
                className="w-full rounded-md border border-white/12 bg-[#0B0B0D] px-3.5 py-2.5 text-sm text-[#F4F1EA] placeholder:text-[#6D6A63] focus:border-[#C8A45D] focus:outline-none"
              />
            </div>

            <div>
              <label className="mb-1.5 block text-xs text-[#A8A49B]" htmlFor="auth-role">
                Account Role
              </label>
              <select
                id="auth-role"
                value={role}
                onChange={(e) => setRole(e.target.value as 'CLIENT' | 'CREATOR')}
                className="w-full rounded-md border border-white/12 bg-[#0B0B0D] px-3.5 py-2.5 text-sm text-[#F4F1EA] focus:border-[#C8A45D] focus:outline-none"
              >
                <option value="CLIENT">Private Client (Acquire & Decrypt)</option>
                <option value="CREATOR">Creator / Practitioner (Encrypt & Monetize)</option>
              </select>
            </div>
          </>
        )}

        <div>
          <label className="mb-1.5 block text-xs text-[#A8A49B]" htmlFor="auth-email">
            Email Address
          </label>
          <input
            id="auth-email"
            required
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="client@atelier.com"
            className="w-full rounded-md border border-white/12 bg-[#0B0B0D] px-3.5 py-2.5 text-sm text-[#F4F1EA] placeholder:text-[#6D6A63] focus:border-[#C8A45D] focus:outline-none"
          />
        </div>

        <div>
          <label className="mb-1.5 block text-xs text-[#A8A49B]" htmlFor="auth-password">
            {mode === 'register' ? 'Passphrase (12+ chars, wraps RSA-OAEP keys)' : 'Passphrase'}
          </label>
          <input
            id="auth-password"
            required
            type="password"
            minLength={mode === 'register' ? 12 : 1}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder={mode === 'register' ? 'Minimum 12 characters' : 'Enter your passphrase'}
            className="w-full rounded-md border border-white/12 bg-[#0B0B0D] px-3.5 py-2.5 text-sm text-[#F4F1EA] placeholder:text-[#6D6A63] focus:border-[#C8A45D] focus:outline-none"
          />
        </div>

        {mfaPrompt && (
          <div>
            <label className="mb-1.5 block text-xs text-[#C8A45D]" htmlFor="auth-totp">
              6-Digit Authenticator Code
            </label>
            <input
              id="auth-totp"
              required
              maxLength={6}
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value)}
              placeholder="000000"
              className="tabular-nums w-full rounded-md border border-[#C8A45D]/50 bg-[#0B0B0D] px-3.5 py-2.5 text-center font-mono text-sm tracking-[0.35em] text-[#F4F1EA] focus:border-[#C8A45D] focus:outline-none"
            />
          </div>
        )}

        {error && (
          <p className="rounded-md border border-[#A63A3A]/50 bg-[#A63A3A]/15 px-3.5 py-2.5 text-xs text-[#F4B4B4]">
            {error}
          </p>
        )}

        <button
          type="submit"
          disabled={loading}
          className="flex w-full items-center justify-center gap-2 rounded-md bg-[#C8A45D] px-5 py-3 text-xs font-semibold text-[#0B0B0D] transition-colors duration-150 hover:bg-[#DEC07C] disabled:opacity-50"
        >
          <Lock className="h-3.5 w-3.5" />
          {loading
            ? 'Generating Keys & Verifying...'
            : mode === 'login'
              ? 'Sign In'
              : 'Generate Keypair & Join'}
        </button>
      </form>
    </div>
  );
}
