import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { ShieldAlert, UserCheck } from 'lucide-react';
import { apiFetch, type Capabilities, type Role, type SessionUser } from '../lib/api';
import { generateUserKeyPairAndWrap } from '../lib/crypto';
import type { AppView } from './HeaderNav';

interface GovernanceViewProps {
  user: SessionUser | null;
  token: string | null;
  capabilities: Capabilities | null;
  onAuthenticated: (user: SessionUser, token: string) => void;
  onNavigate: (view: AppView) => void;
  onRefreshCapabilities: () => void;
}

interface AdminUserRow {
  id: string;
  name: string;
  email: string;
  role: Role;
  mfaEnabled: boolean;
  isSuspended: boolean;
  createdAt: string;
}

interface AuditEntry {
  id: string;
  action: string;
  resourceType: string;
  actorEmail: string | null;
  ipAddress: string;
  createdAt: string;
}

interface AdminOverview {
  users: AdminUserRow[];
  auditLogs: AuditEntry[];
  platformRevenue: {
    totalAmountCents: number;
    totalFeesCents: number;
    ordersCount: number;
  };
}

export function GovernanceView({
  user,
  token,
  capabilities,
  onAuthenticated,
  onNavigate,
  onRefreshCapabilities,
}: GovernanceViewProps) {
  const [overview, setOverview] = useState<AdminOverview | null>(null);
  const [error, setError] = useState<string | null>(null);

  // First-run admin claim form state
  const [adminName, setAdminName] = useState('');
  const [adminEmail, setAdminEmail] = useState('');
  const [adminPassword, setAdminPassword] = useState('');
  const [adminPasscode, setAdminPasscode] = useState('');
  const [claimBusy, setClaimBusy] = useState(false);

  const loadOverview = useCallback(async () => {
    if (!token || user?.role !== 'ADMIN') return;
    try {
      const data = await apiFetch<AdminOverview>('/api/admin/overview', {}, token);
      setOverview(data);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Administrator MFA verification required.');
    }
  }, [token, user]);

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  async function handleClaimAdmin(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setClaimBusy(true);
    try {
      const keys = await generateUserKeyPairAndWrap(adminPassword);
      const data = await apiFetch<{ user: SessionUser; token: string }>('/api/admin/bootstrap', {
        method: 'POST',
        body: JSON.stringify({
          name: adminName,
          email: adminEmail,
          password: adminPassword,
          passcode: adminPasscode || undefined,
          ...keys,
        }),
      });
      onAuthenticated(data.user, data.token);
      onRefreshCapabilities();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to claim Administrator access.');
    } finally {
      setClaimBusy(false);
    }
  }

  async function toggleSuspend(target: AdminUserRow) {
    if (!token) return;
    await apiFetch(
      `/api/admin/users/${target.id}`,
      {
        method: 'PATCH',
        body: JSON.stringify({ isSuspended: !target.isSuspended }),
      },
      token
    );
    await loadOverview();
  }

  async function updateRole(target: AdminUserRow, role: Role) {
    if (!token) return;
    await apiFetch(
      `/api/admin/users/${target.id}`,
      {
        method: 'PATCH',
        body: JSON.stringify({ role }),
      },
      token
    );
    await loadOverview();
  }

  if (user?.role !== 'ADMIN') {
    const canClaim =
      capabilities?.adminClaimAvailable || capabilities?.adminPasscodeConfigured;

    return (
      <section className="mx-auto max-w-[1200px] px-6 py-12">
        <div className="mx-auto max-w-lg rounded-lg border border-white/12 bg-[#141418] p-8">
          <p className="text-xs text-[#C8A45D]">Governance & Compliance</p>
          <h1 className="mt-1 font-serif text-3xl font-medium text-[#F4F1EA]">
            {capabilities?.adminClaimAvailable
              ? 'Claim First-Run Administrator'
              : 'Administrator Access'}
          </h1>

          {canClaim ? (
            <form onSubmit={handleClaimAdmin} className="mt-6 space-y-4">
              <p className="text-xs leading-relaxed text-[#A8A49B]">
                {capabilities?.adminPasscodeConfigured
                  ? 'Enter the server ADMIN_PASSCODE along with your administrator credentials to initialize Governance access.'
                  : 'No Administrator has been claimed yet. Set your initial Administrator credentials below; this one-time claim locks immediately once completed.'}
              </p>

              <input
                required
                value={adminName}
                onChange={(e) => setAdminName(e.target.value)}
                placeholder="Administrator Name"
                className="w-full rounded-md border border-white/12 bg-[#0B0B0D] px-3.5 py-2.5 text-sm text-[#F4F1EA] focus:border-[#C8A45D] focus:outline-none"
              />
              <input
                required
                type="email"
                value={adminEmail}
                onChange={(e) => setAdminEmail(e.target.value)}
                placeholder="compliance@atelier.com"
                className="w-full rounded-md border border-white/12 bg-[#0B0B0D] px-3.5 py-2.5 text-sm text-[#F4F1EA] focus:border-[#C8A45D] focus:outline-none"
              />
              <input
                required
                type="password"
                minLength={12}
                value={adminPassword}
                onChange={(e) => setAdminPassword(e.target.value)}
                placeholder="Passphrase (12+ characters)"
                className="w-full rounded-md border border-white/12 bg-[#0B0B0D] px-3.5 py-2.5 text-sm text-[#F4F1EA] focus:border-[#C8A45D] focus:outline-none"
              />
              {capabilities?.adminPasscodeConfigured && (
                <input
                  required
                  type="password"
                  value={adminPasscode}
                  onChange={(e) => setAdminPasscode(e.target.value)}
                  placeholder="Server ADMIN_PASSCODE"
                  className="w-full rounded-md border border-[#C8A45D]/40 bg-[#0B0B0D] px-3.5 py-2.5 text-sm text-[#F4F1EA] focus:border-[#C8A45D] focus:outline-none"
                />
              )}

              {error && (
                <p className="rounded-md border border-[#A63A3A]/50 bg-[#A63A3A]/15 px-3.5 py-2.5 text-xs text-[#F4B4B4]">
                  {error}
                </p>
              )}

              <button
                type="submit"
                disabled={claimBusy}
                className="w-full rounded-md bg-[#C8A45D] px-5 py-3 text-xs font-semibold text-[#0B0B0D] transition-colors hover:bg-[#DEC07C] disabled:opacity-50"
              >
                {claimBusy ? 'Provisioning Admin Keys...' : 'Claim Administrator Access'}
              </button>
            </form>
          ) : (
            <p className="mt-4 text-sm text-[#A8A49B]">
              An Administrator account is already registered. Sign in with that account and enable
              TOTP MFA to inspect RBAC controls and HIPAA audit records.
            </p>
          )}
        </div>
      </section>
    );
  }

  return (
    <section className="mx-auto max-w-[1200px] space-y-10 px-6 py-12">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-white/10 pb-6">
        <div>
          <p className="text-xs text-[#C8A45D]">Governance Console</p>
          <h1 className="mt-1 font-serif text-4xl font-medium text-[#F4F1EA]">
            RBAC & HIPAA Audit Trail
          </h1>
        </div>
        {!user.mfaEnabled && (
          <button
            type="button"
            onClick={() => onNavigate('security')}
            className="rounded-md bg-[#C8A45D] px-5 py-2.5 text-xs font-semibold text-[#0B0B0D] hover:bg-[#DEC07C]"
          >
            Enroll TOTP MFA to Unlock Governance
          </button>
        )}
      </div>

      {error && (
        <div className="rounded-lg border border-[#C8A45D]/40 bg-[#141418] p-5 text-sm text-[#F4F1EA]">
          {error}
        </div>
      )}

      {overview && (
        <>
          <div className="grid grid-cols-1 border-y border-white/10 bg-[#141418] sm:grid-cols-3">
            <div className="border-b border-white/10 p-6 sm:border-b-0 sm:border-r">
              <p className="text-xs text-[#A8A49B]">Platform Settlement Volume</p>
              <p className="tabular-nums mt-2 font-mono text-2xl text-[#C8A45D]">
                ${(overview.platformRevenue.totalAmountCents / 100).toFixed(2)}
              </p>
            </div>
            <div className="border-b border-white/10 p-6 sm:border-b-0 sm:border-r">
              <p className="text-xs text-[#A8A49B]">Platform Commission (10%)</p>
              <p className="tabular-nums mt-2 font-mono text-2xl text-[#F4F1EA]">
                ${(overview.platformRevenue.totalFeesCents / 100).toFixed(2)}
              </p>
            </div>
            <div className="p-6">
              <p className="text-xs text-[#A8A49B]">Completed Orders</p>
              <p className="tabular-nums mt-2 font-mono text-2xl text-[#F4F1EA]">
                {overview.platformRevenue.ordersCount}
              </p>
            </div>
          </div>

          <div className="rounded-lg border border-white/12 bg-[#141418] p-6">
            <h2 className="mb-4 flex items-center gap-2 font-serif text-2xl font-medium text-[#F4F1EA]">
              <UserCheck className="h-5 w-5 text-[#C8A45D]" /> Member Directory & Access Control
            </h2>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-white/10 text-[#A8A49B]">
                  <tr>
                    <th className="py-3 font-medium">Member</th>
                    <th className="py-3 font-medium">Role</th>
                    <th className="py-3 font-medium">MFA</th>
                    <th className="py-3 font-medium">Status</th>
                    <th className="py-3 text-right font-medium">Governance</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/8">
                  {overview.users.map((u) => (
                    <tr key={u.id}>
                      <td className="py-3 pr-4">
                        <p className="font-medium text-[#F4F1EA]">{u.name}</p>
                        <p className="text-[#A8A49B]">{u.email}</p>
                      </td>
                      <td className="py-3 pr-4">
                        <select
                          aria-label={`Role for ${u.email}`}
                          value={u.role}
                          onChange={(e) => updateRole(u, e.target.value as Role)}
                          className="rounded border border-white/12 bg-[#0B0B0D] px-2.5 py-1 font-mono text-xs text-[#C8A45D]"
                        >
                          <option value="CLIENT">CLIENT</option>
                          <option value="CREATOR">CREATOR</option>
                          <option value="ADMIN">ADMIN</option>
                        </select>
                      </td>
                      <td className="py-3 pr-4 text-[#F4F1EA]">
                        {u.mfaEnabled ? 'Active' : 'Pending'}
                      </td>
                      <td className="py-3 pr-4 text-[#F4F1EA]">
                        {u.isSuspended ? 'Suspended' : 'Active'}
                      </td>
                      <td className="py-3 text-right">
                        <button
                          type="button"
                          onClick={() => toggleSuspend(u)}
                          disabled={u.id === user.id}
                          className="rounded border border-white/15 px-3 py-1 text-xs text-[#F4F1EA] hover:border-[#C8A45D] disabled:opacity-40"
                        >
                          {u.isSuspended ? 'Restore' : 'Suspend'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="rounded-lg border border-white/12 bg-[#141418] p-6">
            <h2 className="mb-4 flex items-center gap-2 font-serif text-2xl font-medium text-[#F4F1EA]">
              <ShieldAlert className="h-5 w-5 text-[#C8A45D]" /> Immutable HIPAA Audit Log
            </h2>
            <div className="max-h-96 overflow-x-auto overflow-y-auto">
              <table className="w-full text-left font-mono text-xs">
                <thead className="border-b border-white/10 text-[#A8A49B]">
                  <tr>
                    <th className="py-2.5 font-medium">Action</th>
                    <th className="py-2.5 font-medium">Actor</th>
                    <th className="py-2.5 font-medium">Resource</th>
                    <th className="py-2.5 font-medium">IP Address</th>
                    <th className="py-2.5 text-right font-medium">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/8">
                  {overview.auditLogs.map((log) => (
                    <tr key={log.id}>
                      <td className="py-2.5 pr-4 text-[#C8A45D]">{log.action}</td>
                      <td className="py-2.5 pr-4 text-[#F4F1EA]">
                        {log.actorEmail ?? 'anonymous'}
                      </td>
                      <td className="py-2.5 pr-4 text-[#A8A49B]">{log.resourceType}</td>
                      <td className="tabular-nums py-2.5 pr-4 text-[#A8A49B]">{log.ipAddress}</td>
                      <td className="tabular-nums py-2.5 text-right text-[#A8A49B]">
                        {new Date(log.createdAt).toLocaleString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </section>
  );
}
