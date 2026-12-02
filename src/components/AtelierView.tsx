import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { CheckCircle2, Lock, UploadCloud } from 'lucide-react';
import { apiFetch, type SessionUser } from '../lib/api';
import { encryptFileForVault } from '../lib/crypto';
import type { AppView } from './HeaderNav';

interface AtelierViewProps {
  user: SessionUser | null;
  token: string | null;
  onNavigate: (view: AppView) => void;
  onRequireAuth: () => void;
}

interface AnalyticsResponse {
  grossRevenueCents: number;
  totalSales: number;
  funnel: Record<string, number>;
  topAssets: Array<{
    id: string;
    title: string;
    slug: string;
    category: string;
    priceCents: number;
    isFree: boolean;
    isHipaaPhi: boolean;
    ordersCount: number;
    grantsCount: number;
  }>;
}

export function AtelierView({ user, token, onNavigate, onRequireAuth }: AtelierViewProps) {
  const [analytics, setAnalytics] = useState<AnalyticsResponse | null>(null);
  const [gateError, setGateError] = useState<string | null>(null);

  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [category, setCategory] = useState<'Editorial' | 'Wellness' | 'Masterclass' | 'Archive'>(
    'Editorial'
  );
  const [priceUsd, setPriceUsd] = useState('145.00');
  const [isFree, setIsFree] = useState(false);
  const [isHipaaPhi, setIsHipaaPhi] = useState(true);
  const [stage, setStage] = useState<'idle' | 'encrypting' | 'uploading' | 'saving' | 'done'>(
    'idle'
  );
  const [uploadError, setUploadError] = useState<string | null>(null);

  const loadAnalytics = useCallback(async () => {
    if (!token || !user) return;
    try {
      const data = await apiFetch<AnalyticsResponse>('/api/analytics', {}, token);
      setAnalytics(data);
      setGateError(null);
    } catch (err) {
      setGateError(
        err instanceof Error ? err.message : 'Creator MFA authorization required.'
      );
    }
  }, [token, user]);

  useEffect(() => {
    loadAnalytics();
  }, [loadAnalytics]);

  async function handleUpload(e: FormEvent) {
    e.preventDefault();
    if (!token || !user) return;
    if (!file) {
      setUploadError('Select a digital file to encrypt locally.');
      return;
    }
    if (!user.publicKeyJwk) {
      setUploadError('No RSA-OAEP public keypair found on this account.');
      return;
    }

    setUploadError(null);
    try {
      setStage('encrypting');
      const encrypted = await encryptFileForVault(file, user.publicKeyJwk);

      setStage('uploading');
      const urlData = await apiFetch<{
        encryptedStorageKey: string;
        uploadUrl: string;
        requiredHeaders: Record<string, string>;
      }>(
        '/api/assets/upload-url',
        {
          method: 'POST',
          body: JSON.stringify({ fileSizeBytes: encrypted.encryptedBlob.size }),
        },
        token
      );

      const putRes = await fetch(urlData.uploadUrl, {
        method: 'PUT',
        headers: urlData.requiredHeaders,
        body: encrypted.encryptedBlob,
      });
      if (!putRes.ok) {
        throw new Error('Encrypted ciphertext upload failed.');
      }

      setStage('saving');
      const priceCents = isFree ? 0 : Math.round(parseFloat(priceUsd || '0') * 100);
      await apiFetch(
        '/api/assets',
        {
          method: 'POST',
          body: JSON.stringify({
            title,
            description,
            category,
            priceCents,
            isFree,
            isHipaaPhi,
            encryptedStorageKey: urlData.encryptedStorageKey,
            originalFileName: file.name,
            mimeType: file.type || 'application/octet-stream',
            fileSizeBytes: file.size,
            ivBase64: encrypted.ivBase64,
            sha256Checksum: encrypted.sha256Checksum,
            wrappedDekCreator: encrypted.wrappedDekCreator,
            rawDekBase64: encrypted.rawDekBase64,
          }),
        },
        token
      );

      setStage('done');
      setFile(null);
      setTitle('');
      setDescription('');
      await loadAnalytics();
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : 'Unable to publish encrypted edition.');
      setStage('idle');
    }
  }

  if (!user || !token) {
    return (
      <section className="mx-auto max-w-[1200px] px-6 py-16">
        <div className="rounded-lg border border-white/12 bg-[#141418] p-10 text-center">
          <h1 className="font-serif text-3xl font-medium text-[#F4F1EA]">Creator Atelier</h1>
          <p className="mx-auto mt-3 max-w-md text-sm text-[#A8A49B]">
            Sign in with a Creator or Administrator account to encrypt editions in your browser and
            inspect revenue telemetry.
          </p>
          <button
            type="button"
            onClick={onRequireAuth}
            className="mt-6 rounded-md bg-[#C8A45D] px-6 py-2.5 text-xs font-semibold text-[#0B0B0D] transition-colors hover:bg-[#DEC07C]"
          >
            Sign In
          </button>
        </div>
      </section>
    );
  }

  if (user.role !== 'CREATOR' && user.role !== 'ADMIN') {
    return (
      <section className="mx-auto max-w-[1200px] px-6 py-16">
        <div className="rounded-lg border border-white/12 bg-[#141418] p-10">
          <h1 className="font-serif text-3xl font-medium text-[#F4F1EA]">Creator Atelier</h1>
          <p className="mt-3 text-sm text-[#A8A49B]">
            Your active account holds the <span className="font-mono text-[#F4F1EA]">CLIENT</span>{' '}
            role. Create a Creator account or ask an Administrator in Governance to elevate your
            role.
          </p>
        </div>
      </section>
    );
  }

  return (
    <section className="mx-auto max-w-[1200px] space-y-10 px-6 py-12">
      <div className="flex flex-wrap items-end justify-between gap-4 border-b border-white/10 pb-6">
        <div>
          <p className="text-xs text-[#C8A45D]">Creator Studio</p>
          <h1 className="mt-1 font-serif text-4xl font-medium text-[#F4F1EA]">
            Atelier & Revenue Ledger
          </h1>
        </div>
        {!user.mfaEnabled && (
          <button
            type="button"
            onClick={() => onNavigate('security')}
            className="rounded-md bg-[#C8A45D] px-5 py-2.5 text-xs font-semibold text-[#0B0B0D] hover:bg-[#DEC07C]"
          >
            Enroll TOTP MFA to Unlock Atelier
          </button>
        )}
      </div>

      {gateError && (
        <div className="rounded-lg border border-[#C8A45D]/40 bg-[#141418] p-5 text-sm text-[#F4F1EA]">
          {gateError}
        </div>
      )}

      {analytics && (
        <div className="grid grid-cols-2 border-y border-white/10 bg-[#141418] sm:grid-cols-4">
          <div className="border-b border-white/10 p-6 sm:border-b-0 sm:border-r">
            <p className="text-xs text-[#A8A49B]">Gross Revenue</p>
            <p className="tabular-nums mt-2 font-mono text-2xl text-[#C8A45D]">
              ${(analytics.grossRevenueCents / 100).toFixed(2)}
            </p>
          </div>
          <div className="border-b border-white/10 p-6 sm:border-b-0 sm:border-r">
            <p className="text-xs text-[#A8A49B]">Paid Acquisitions</p>
            <p className="tabular-nums mt-2 font-mono text-2xl text-[#F4F1EA]">
              {analytics.totalSales}
            </p>
          </div>
          <div className="border-r border-white/10 p-6">
            <p className="text-xs text-[#A8A49B]">Checkouts Initiated</p>
            <p className="tabular-nums mt-2 font-mono text-2xl text-[#F4F1EA]">
              {analytics.funnel.CHECKOUT_START ?? 0}
            </p>
          </div>
          <div className="p-6">
            <p className="text-xs text-[#A8A49B]">Encrypted Downloads</p>
            <p className="tabular-nums mt-2 font-mono text-2xl text-[#F4F1EA]">
              {analytics.funnel.DOWNLOAD ?? 0}
            </p>
          </div>
        </div>
      )}

      {user.mfaEnabled && (
        <div className="grid gap-10 lg:grid-cols-12">
          <form
            onSubmit={handleUpload}
            className="space-y-5 rounded-lg border border-white/12 bg-[#141418] p-6 lg:col-span-6"
          >
            <div className="flex items-center justify-between border-b border-white/10 pb-4">
              <h2 className="font-serif text-2xl font-medium text-[#F4F1EA]">
                Publish Encrypted Edition
              </h2>
              <span className="inline-flex items-center gap-1.5 text-xs text-[#C8A45D]">
                <Lock className="h-3.5 w-3.5" /> Browser AES-256-GCM
              </span>
            </div>

            {uploadError && (
              <p className="rounded-md border border-[#A63A3A]/50 bg-[#A63A3A]/15 px-3.5 py-2.5 text-xs text-[#F4B4B4]">
                {uploadError}
              </p>
            )}

            <div className="grid gap-4 sm:grid-cols-2">
              <input
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Edition or Protocol Title"
                className="rounded-md border border-white/12 bg-[#0B0B0D] px-3.5 py-2.5 text-sm text-[#F4F1EA] placeholder:text-[#6D6A63] focus:border-[#C8A45D] focus:outline-none"
              />
              <select
                value={category}
                onChange={(e) =>
                  setCategory(
                    e.target.value as 'Editorial' | 'Wellness' | 'Masterclass' | 'Archive'
                  )
                }
                className="rounded-md border border-white/12 bg-[#0B0B0D] px-3.5 py-2.5 text-sm text-[#F4F1EA] focus:border-[#C8A45D] focus:outline-none"
              >
                <option value="Editorial">Editorial</option>
                <option value="Wellness">Wellness</option>
                <option value="Masterclass">Masterclass</option>
                <option value="Archive">Archive</option>
              </select>
            </div>

            <textarea
              required
              rows={3}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Describe provenance, clinical protocol, or edition contents..."
              className="w-full rounded-md border border-white/12 bg-[#0B0B0D] px-3.5 py-2.5 text-sm text-[#F4F1EA] placeholder:text-[#6D6A63] focus:border-[#C8A45D] focus:outline-none"
            />

            <div className="flex flex-wrap items-center gap-5 text-xs text-[#F4F1EA]">
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={isFree}
                  onChange={(e) => setIsFree(e.target.checked)}
                />
                <span>Complimentary Tier</span>
              </label>

              {!isFree && (
                <div className="flex items-center gap-2">
                  <span className="text-[#A8A49B]">USD</span>
                  <input
                    type="number"
                    step="0.01"
                    min="1"
                    value={priceUsd}
                    onChange={(e) => setPriceUsd(e.target.value)}
                    className="tabular-nums w-28 rounded-md border border-white/12 bg-[#0B0B0D] px-3 py-1.5 font-mono text-sm text-[#F4F1EA]"
                  />
                </div>
              )}

              <label className="flex items-center gap-2 text-[#C8A45D]">
                <input
                  type="checkbox"
                  checked={isHipaaPhi}
                  onChange={(e) => setIsHipaaPhi(e.target.checked)}
                />
                <span>HIPAA PHI Custody</span>
              </label>
            </div>

            <label className="flex cursor-pointer flex-col items-center justify-center rounded-md border border-dashed border-white/20 bg-[#0B0B0D] p-6 text-center transition-colors hover:border-[#C8A45D]">
              <UploadCloud className="h-6 w-6 text-[#C8A45D]" strokeWidth={1.6} />
              <span className="mt-2 text-sm text-[#F4F1EA]">
                {file
                  ? `${file.name} (${(file.size / 1024).toFixed(1)} KB)`
                  : 'Choose local file to encrypt before upload'}
              </span>
              <input
                type="file"
                className="hidden"
                onChange={(e) => {
                  setFile(e.target.files?.[0] ?? null);
                  setStage('idle');
                }}
              />
            </label>

            <button
              type="submit"
              disabled={stage !== 'idle' && stage !== 'done'}
              className="flex w-full items-center justify-center gap-2 rounded-md bg-[#C8A45D] px-5 py-3 text-xs font-semibold text-[#0B0B0D] transition-colors hover:bg-[#DEC07C] disabled:opacity-50"
            >
              {stage === 'encrypting' && 'Encrypting Locally (AES-256-GCM)...'}
              {stage === 'uploading' && 'Uploading Ciphertext to Vault...'}
              {stage === 'saving' && 'Sealing Cryptographic Envelope...'}
              {stage === 'done' && (
                <>
                  <CheckCircle2 className="h-4 w-4" /> Published to Private Vault
                </>
              )}
              {stage === 'idle' && 'Encrypt & Publish Edition'}
            </button>
          </form>

          <div className="rounded-lg border border-white/12 bg-[#141418] p-6 lg:col-span-6">
            <h2 className="border-b border-white/10 pb-4 font-serif text-2xl font-medium text-[#F4F1EA]">
              Published Catalog Ledger
            </h2>
            {!analytics || analytics.topAssets.length === 0 ? (
              <p className="py-10 text-center text-sm text-[#A8A49B]">
                No encrypted editions published under this studio yet.
              </p>
            ) : (
              <div className="mt-4 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-white/10 text-[#A8A49B]">
                    <tr>
                      <th className="py-2.5 font-medium">Edition</th>
                      <th className="py-2.5 font-medium">Category</th>
                      <th className="py-2.5 text-right font-medium">Price</th>
                      <th className="py-2.5 text-right font-medium">Grants</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/8">
                    {analytics.topAssets.map((asset) => (
                      <tr key={asset.id}>
                        <td className="py-3 pr-3 font-medium text-[#F4F1EA]">{asset.title}</td>
                        <td className="py-3 pr-3 text-[#A8A49B]">{asset.category}</td>
                        <td className="tabular-nums py-3 pr-3 text-right font-mono text-[#C8A45D]">
                          {asset.isFree ? 'Free' : `$${(asset.priceCents / 100).toFixed(2)}`}
                        </td>
                        <td className="tabular-nums py-3 text-right font-mono text-[#F4F1EA]">
                          {asset.grantsCount}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
