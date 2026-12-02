import { useState, type FormEvent } from 'react';
import { ShieldCheck } from 'lucide-react';
import { apiFetch, type SessionUser } from '../lib/api';

interface SecurityViewProps {
  user: SessionUser | null;
  token: string | null;
  onRequireAuth: () => void;
  onRefreshUser: () => void;
}

export function SecurityView({
  user,
  token,
  onRequireAuth,
  onRefreshUser,
}: SecurityViewProps) {
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  const [manualSecret, setManualSecret] = useState<string | null>(null);
  const [code, setCode] = useState('');
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function initMfa() {
    if (!token) return;
    setBusy(true);
    setError(null);
    setStatus(null);
    try {
      const data = await apiFetch<{ qrDataUrl: string; manualSecret: string }>(
        '/api/auth/mfa/setup',
        { method: 'POST' },
        token
      );
      setQrDataUrl(data.qrDataUrl);
      setManualSecret(data.manualSecret);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to initialize TOTP setup.');
    } finally {
      setBusy(false);
    }
  }

  async function verifyMfa(e: FormEvent) {
    e.preventDefault();
    if (!token) return;
    setBusy(true);
    setError(null);
    try {
      await apiFetch(
        '/api/auth/mfa/verify',
        { method: 'POST', body: JSON.stringify({ code: code.trim() }) },
        token
      );
      setStatus('RFC 6238 TOTP Multi-Factor Authentication is now active.');
      setQrDataUrl(null);
      setCode('');
      onRefreshUser();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Verification failed.');
    } finally {
      setBusy(false);
    }
  }

  if (!user || !token) {
    return (
      <section className="mx-auto max-w-[1200px] px-6 py-16">
        <div className="mx-auto max-w-lg rounded-lg border border-white/12 bg-[#141418] p-8 text-center">
          <h1 className="font-serif text-3xl font-medium text-[#F4F1EA]">Security & MFA</h1>
          <p className="mt-3 text-sm text-[#A8A49B]">
            Sign in to enroll your TOTP authenticator and inspect your RSA-OAEP keypair posture.
          </p>
          <button
            type="button"
            onClick={onRequireAuth}
            className="mt-6 rounded-md bg-[#C8A45D] px-6 py-2.5 text-xs font-semibold text-[#0B0B0D] hover:bg-[#DEC07C]"
          >
            Sign In
          </button>
        </div>
      </section>
    );
  }

  return (
    <section className="mx-auto max-w-[1200px] px-6 py-12">
      <div className="mx-auto max-w-xl rounded-lg border border-white/12 bg-[#141418] p-8">
        <div className="flex items-center gap-3 border-b border-white/10 pb-5">
          <ShieldCheck className="h-6 w-6 text-[#C8A45D]" />
          <div>
            <h1 className="font-serif text-3xl font-medium text-[#F4F1EA]">
              Security & HIPAA MFA
            </h1>
            <p className="text-xs text-[#A8A49B]">
              {user.email} · Role: {user.role}
            </p>
          </div>
        </div>

        <dl className="my-6 grid grid-cols-1 gap-4 border-b border-white/10 pb-6 sm:grid-cols-2">
          <div>
            <dt className="text-xs text-[#A8A49B]">Two-Factor Status</dt>
            <dd className="mt-1 text-sm font-medium text-[#C8A45D]">
              {user.mfaEnabled ? 'TOTP Active' : 'Enrollment Required for Creators/Admins'}
            </dd>
          </div>
          <div>
            <dt className="text-xs text-[#A8A49B]">Session Policy</dt>
            <dd className="mt-1 text-sm text-[#F4F1EA]">15-Minute HIPAA Idle Logoff</dd>
          </div>
          <div className="sm:col-span-2">
            <dt className="text-xs text-[#A8A49B]">Client Keypair Custody</dt>
            <dd className="mt-1 font-mono text-xs text-[#F4F1EA]">
              {user.publicKeyJwk
                ? 'RSA-OAEP 2048-bit Public Key Registered (PBKDF2 Wrapped)'
                : 'Standard Session Custody'}
            </dd>
          </div>
        </dl>

        {!qrDataUrl ? (
          <button
            type="button"
            onClick={initMfa}
            disabled={busy}
            className="rounded-md bg-[#C8A45D] px-6 py-3 text-xs font-semibold text-[#0B0B0D] transition-colors hover:bg-[#DEC07C] disabled:opacity-50"
          >
            {user.mfaEnabled ? 'Rotate TOTP Authenticator' : 'Enroll Authenticator App'}
          </button>
        ) : (
          <form onSubmit={verifyMfa} className="space-y-4">
            <div className="flex justify-center">
              <img
                src={qrDataUrl}
                alt="TOTP Authenticator QR Code"
                className="h-44 w-44 rounded-md bg-white p-2"
              />
            </div>
            <p className="text-center font-mono text-xs text-[#A8A49B]">
              Manual Base32 Key: <span className="text-[#F4F1EA]">{manualSecret}</span>
            </p>
            <input
              required
              maxLength={6}
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="Enter 6-digit code"
              className="tabular-nums w-full rounded-md border border-white/15 bg-[#0B0B0D] px-4 py-2.5 text-center font-mono text-sm tracking-[0.4em] text-[#F4F1EA] focus:border-[#C8A45D] focus:outline-none"
            />
            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-md bg-[#C8A45D] px-5 py-3 text-xs font-semibold text-[#0B0B0D] hover:bg-[#DEC07C] disabled:opacity-50"
            >
              Verify & Activate MFA
            </button>
          </form>
        )}

        {error && (
          <p className="mt-4 rounded-md border border-[#A63A3A]/50 bg-[#A63A3A]/15 px-3.5 py-2.5 text-xs text-[#F4B4B4]">
            {error}
          </p>
        )}
        {status && <p className="mt-4 text-sm text-[#C8A45D]">{status}</p>}
      </div>
    </section>
  );
}
