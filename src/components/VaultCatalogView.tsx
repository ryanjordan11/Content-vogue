import { useEffect, useState } from 'react';
import { ArrowLeft, CheckCircle2, Download, Lock, Search, Shield } from 'lucide-react';
import {
  apiFetch,
  type Capabilities,
  type SessionUser,
  type VaultEdition,
} from '../lib/api';
import { decryptDownloadedVaultFile } from '../lib/crypto';
import { CheckoutModal } from './CheckoutModal';
import { VaultImage } from './VaultImage';

interface VaultCatalogViewProps {
  selectedSlug: string | null;
  onSelectSlug: (slug: string | null) => void;
  user: SessionUser | null;
  token: string | null;
  capabilities: Capabilities | null;
  onRequireAuth: () => void;
  onRefreshUser: () => void;
}

const CATEGORIES = ['ALL', 'Editorial', 'Wellness', 'Masterclass', 'Archive'] as const;

export function VaultCatalogView({
  selectedSlug,
  onSelectSlug,
  user,
  token,
  capabilities,
  onRequireAuth,
  onRefreshUser,
}: VaultCatalogViewProps) {
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState<string>('ALL');
  const [hipaaOnly, setHipaaOnly] = useState(false);
  const [editions, setEditions] = useState<VaultEdition[]>([]);
  const [loading, setLoading] = useState(true);

  const [detailEdition, setDetailEdition] = useState<VaultEdition | null>(null);
  const [hasGrant, setHasGrant] = useState(false);
  const [showCheckout, setShowCheckout] = useState(false);
  const [decryptBusy, setDecryptBusy] = useState(false);
  const [decryptStatus, setDecryptStatus] = useState<string | null>(null);
  const [decryptedPreview, setDecryptedPreview] = useState<{
    text: string | null;
    blobUrl: string;
    fileName: string;
    verifiedSha256: string;
  } | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    const timer = setTimeout(async () => {
      setLoading(true);
      try {
        const params = new URLSearchParams({
          q: query,
          category,
          hipaa: String(hipaaOnly),
        });
        const data = await apiFetch<{ results: VaultEdition[] }>(
          `/api/search?${params.toString()}`,
          { signal: controller.signal }
        );
        setEditions(data.results ?? []);
      } catch {
        // ignore abort
      } finally {
        setLoading(false);
      }
    }, 180);

    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [query, category, hipaaOnly]);

  useEffect(() => {
    setDecryptedPreview((prev) => {
      if (prev) URL.revokeObjectURL(prev.blobUrl);
      return null;
    });
    setDecryptStatus(null);

    if (!selectedSlug) {
      setDetailEdition(null);
      setHasGrant(false);
      return;
    }

    apiFetch<{ asset: VaultEdition; hasGrant: boolean }>(
      `/api/assets/${encodeURIComponent(selectedSlug)}`,
      {},
      token
    )
      .then((data) => {
        setDetailEdition(data.asset);
        setHasGrant(data.hasGrant);
      })
      .catch(() => {
        setDetailEdition(null);
      });
  }, [selectedSlug, token]);

  async function handleUnlockAndDecrypt() {
    if (!detailEdition) return;
    if (!user || !token) {
      onRequireAuth();
      return;
    }

    setDecryptBusy(true);
    setDecryptStatus('Verifying access license and fetching signed ciphertext...');
    try {
      const res = await fetch(`/api/assets/${detailEdition.id}/download`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}` },
      });

      if (res.status === 403 && !detailEdition.isFree && !hasGrant) {
        setDecryptBusy(false);
        setDecryptStatus(null);
        setShowCheckout(true);
        return;
      }

      const data = (await res.json()) as {
        error?: string;
        downloadUrl: string;
        ivBase64: string;
        mimeType: string;
        originalFileName: string;
        sha256Checksum: string;
        rawDekBase64: string | null;
      };
      if (!res.ok) {
        throw new Error(data.error || 'Decryption authorization denied.');
      }
      if (!data.rawDekBase64) {
        throw new Error('Decryption envelope unavailable for this edition.');
      }

      setDecryptStatus('Downloading ciphertext and decrypting locally via AES-256-GCM...');
      const blobRes = await fetch(data.downloadUrl);
      if (!blobRes.ok) {
        throw new Error('Unable to fetch encrypted vault object.');
      }
      const encryptedBuffer = await blobRes.arrayBuffer();

      const decrypted = await decryptDownloadedVaultFile({
        encryptedBuffer,
        ivBase64: data.ivBase64,
        rawDekBase64: data.rawDekBase64,
        mimeType: data.mimeType,
      });

      const isText = data.mimeType.startsWith('text/') || data.mimeType.includes('json');
      const previewText = isText ? await decrypted.blob.text() : null;
      const blobUrl = URL.createObjectURL(decrypted.blob);

      setDecryptedPreview({
        text: previewText,
        blobUrl,
        fileName: data.originalFileName || `${detailEdition.slug}.bin`,
        verifiedSha256: decrypted.verifiedSha256,
      });
      setHasGrant(true);
      onRefreshUser();
      setDecryptStatus('Decrypted cleanly in browser memory with verified SHA-256 integrity.');
    } catch (err) {
      setDecryptStatus(err instanceof Error ? err.message : 'Decryption failed.');
    } finally {
      setDecryptBusy(false);
    }
  }

  if (selectedSlug && detailEdition) {
    return (
      <section className="mx-auto max-w-[1200px] px-6 py-12">
        <button
          type="button"
          onClick={() => onSelectSlug(null)}
          className="mb-8 inline-flex items-center gap-2 text-xs text-[#A8A49B] transition-colors hover:text-[#F4F1EA]"
        >
          <ArrowLeft className="h-4 w-4" /> Back to Private Vault
        </button>

        <div className="grid items-start gap-10 lg:grid-cols-12">
          {/* Left Sticky Gallery + Cryptographic Manifest */}
          <div className="space-y-6 lg:col-span-6">
            <div className="aspect-[4/3] overflow-hidden rounded-lg border border-white/10 bg-[#141418]">
              <VaultImage
                src={detailEdition.coverImageUrl}
                alt={detailEdition.title}
                className="h-full w-full object-cover"
              />
            </div>

            <div className="border-t border-white/10 pt-5">
              <p className="text-xs text-[#A8A49B]">Cryptographic Integrity Manifest</p>
              <dl className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div>
                  <dt className="text-xs text-[#A8A49B]">SHA-256 Checksum</dt>
                  <dd className="tabular-nums mt-1 truncate font-mono text-xs text-[#C8A45D]">
                    {detailEdition.sha256Checksum}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-[#A8A49B]">Plaintext Size</dt>
                  <dd className="tabular-nums mt-1 font-mono text-xs text-[#F4F1EA]">
                    {(detailEdition.fileSizeBytes / 1024).toFixed(2)} KB
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-[#A8A49B]">Custody Classification</dt>
                  <dd className="mt-1 text-xs text-[#F4F1EA]">
                    {detailEdition.isHipaaPhi
                      ? 'HIPAA PHI Protected (Audit Logged)'
                      : 'Client-Side AES-256-GCM'}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-[#A8A49B]">Original Asset</dt>
                  <dd className="mt-1 truncate font-mono text-xs text-[#F4F1EA]">
                    {detailEdition.originalFileName}
                  </dd>
                </div>
              </dl>
            </div>
          </div>

          {/* Right Contiguous Purchase & Decryption Module */}
          <div className="rounded-lg border border-white/12 bg-[#141418] p-7 lg:col-span-6">
            <div className="flex items-center gap-2 text-xs text-[#A8A45D]">
              <span>{detailEdition.category}</span>
              <span aria-hidden="true">·</span>
              <span>{detailEdition.creatorName}</span>
              {detailEdition.isHipaaPhi && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="text-[#C8A45D]">HIPAA PHI</span>
                </>
              )}
            </div>

            <h1 className="mt-3 font-serif text-3xl font-medium leading-tight text-[#F4F1EA] sm:text-4xl">
              {detailEdition.title}
            </h1>

            <p className="mt-4 text-sm leading-relaxed text-[#A8A49B]">
              {detailEdition.description}
            </p>

            <div className="my-6 flex items-baseline justify-between border-y border-white/10 py-4">
              <span className="text-xs text-[#A8A49B]">Edition License</span>
              <span className="tabular-nums font-mono text-2xl text-[#C8A45D]">
                {detailEdition.isFree
                  ? 'Complimentary'
                  : `$${(detailEdition.priceCents / 100).toFixed(2)} USD`}
              </span>
            </div>

            <div className="space-y-3">
              {!user ? (
                <button
                  type="button"
                  onClick={onRequireAuth}
                  className="flex w-full items-center justify-center gap-2 rounded-md bg-[#C8A45D] px-5 py-3.5 text-xs font-semibold text-[#0B0B0D] transition-colors hover:bg-[#DEC07C]"
                >
                  <Lock className="h-4 w-4" /> Sign In to Acquire or Decrypt
                </button>
              ) : (
                <button
                  type="button"
                  onClick={handleUnlockAndDecrypt}
                  disabled={decryptBusy}
                  className="flex w-full items-center justify-center gap-2 rounded-md bg-[#C8A45D] px-5 py-3.5 text-xs font-semibold text-[#0B0B0D] transition-colors hover:bg-[#DEC07C] disabled:opacity-50"
                >
                  {detailEdition.isFree || hasGrant ? (
                    <Download className="h-4 w-4" />
                  ) : (
                    <Lock className="h-4 w-4" />
                  )}
                  {decryptBusy
                    ? 'Decrypting in Browser...'
                    : detailEdition.isFree || hasGrant
                      ? 'Decrypt & Open Edition'
                      : 'Acquire Edition License'}
                </button>
              )}

              {decryptStatus && (
                <p className="text-xs leading-relaxed text-[#C8A45D]">{decryptStatus}</p>
              )}
            </div>

            {decryptedPreview && (
              <div className="mt-6 border-t border-white/10 pt-6">
                <div className="flex items-center justify-between gap-4">
                  <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#F4F1EA]">
                    <CheckCircle2 className="h-4 w-4 text-[#C8A45D]" />
                    Decrypted Payload Ready
                  </span>
                  <a
                    href={decryptedPreview.blobUrl}
                    download={decryptedPreview.fileName}
                    className="rounded-md border border-[#C8A45D]/50 px-3.5 py-1.5 text-xs font-medium text-[#C8A45D] transition-colors hover:bg-[#C8A45D]/10"
                  >
                    Save File
                  </a>
                </div>

                <p className="tabular-nums mt-2 truncate font-mono text-[11px] text-[#A8A49B]">
                  Verified SHA-256: {decryptedPreview.verifiedSha256}
                </p>

                {decryptedPreview.text && (
                  <pre className="mt-3 max-h-60 overflow-y-auto rounded-md border border-white/10 bg-[#0B0B0D] p-4 font-mono text-xs leading-relaxed text-[#F4F1EA] whitespace-pre-wrap">
                    {decryptedPreview.text}
                  </pre>
                )}
              </div>
            )}
          </div>
        </div>

        {showCheckout && token && (
          <CheckoutModal
            edition={detailEdition}
            token={token}
            capabilities={capabilities}
            onClose={() => setShowCheckout(false)}
            onSuccess={() => {
              setShowCheckout(false);
              setHasGrant(true);
              handleUnlockAndDecrypt();
            }}
          />
        )}
      </section>
    );
  }

  return (
    <section className="mx-auto max-w-[1200px] px-6 py-12">
      <div className="flex flex-col justify-between gap-6 border-b border-white/10 pb-8 lg:flex-row lg:items-end">
        <div>
          <p className="text-xs text-[#C8A45D]">Curated Encrypted Editions</p>
          <h1 className="mt-2 font-serif text-4xl font-medium tracking-tight text-[#F4F1EA] sm:text-5xl">
            The Private Vault
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#A8A49B]" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search editions, wellness, curators..."
              className="w-64 rounded-md border border-white/12 bg-[#141418] py-2 pl-9 pr-3 text-sm text-[#F4F1EA] placeholder:text-[#6D6A63] focus:border-[#C8A45D] focus:outline-none"
            />
          </div>

          <div className="flex items-center gap-1 rounded-md bg-[#141418] p-1">
            {CATEGORIES.map((cat) => (
              <button
                key={cat}
                type="button"
                onClick={() => setCategory(cat)}
                className={`rounded px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  category === cat
                    ? 'bg-[#222229] text-[#F4F1EA]'
                    : 'text-[#A8A49B] hover:text-[#F4F1EA]'
                }`}
              >
                {cat === 'ALL' ? 'All' : cat}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setHipaaOnly((prev) => !prev)}
            className={`inline-flex items-center gap-1.5 rounded-md border px-3.5 py-2 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
              hipaaOnly
                ? 'border-[#C8A45D] bg-[#C8A45D]/12 text-[#C8A45D]'
                : 'border-white/12 bg-[#141418] text-[#A8A49B] hover:text-[#F4F1EA]'
            }`}
          >
            <Shield className="h-3.5 w-3.5" /> HIPAA PHI Only
          </button>
        </div>
      </div>

      {loading ? (
        <div className="mt-10 grid gap-8 sm:grid-cols-2 lg:grid-cols-3">
          {[1, 2, 3].map((n) => (
            <div
              key={n}
              className="aspect-[4/5] animate-pulse rounded-lg border border-white/8 bg-[#141418]"
            />
          ))}
        </div>
      ) : editions.length === 0 ? (
        <div className="mt-10 rounded-lg border border-white/10 bg-[#141418] p-12 text-center">
          <p className="font-serif text-2xl text-[#F4F1EA]">No vault editions matched your filter.</p>
          <p className="mt-2 text-sm text-[#A8A49B]">
            Adjust your search keywords or reset the category filter.
          </p>
        </div>
      ) : (
        <div className="mt-10 grid gap-8 sm:grid-cols-2 lg:grid-cols-3">
          {editions.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectSlug(item.slug)}
              className="group flex flex-col overflow-hidden rounded-lg border border-white/10 bg-[#141418] text-left transition-transform duration-150 hover:-translate-y-0.5 hover:border-[#C8A45D]/50"
            >
              <div className="aspect-[4/3] w-full overflow-hidden bg-[#0B0B0D]">
                <VaultImage
                  src={item.coverImageUrl}
                  alt={item.title}
                  className="h-full w-full object-cover transition-transform duration-300 group-hover:scale-[1.02]"
                />
              </div>

              <div className="flex flex-1 flex-col justify-between p-6">
                <div>
                  <div className="flex items-center gap-2 text-xs text-[#A8A49B]">
                    <span>{item.category}</span>
                    {item.isHipaaPhi && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="text-[#C8A45D]">HIPAA PHI</span>
                      </>
                    )}
                    <span aria-hidden="true">·</span>
                    <span className="tabular-nums font-mono">
                      {(item.fileSizeBytes / 1024).toFixed(1)} KB
                    </span>
                  </div>

                  <h2 className="mt-2.5 font-serif text-2xl font-medium leading-snug text-[#F4F1EA] transition-colors group-hover:text-[#C8A45D]">
                    {item.title}
                  </h2>

                  <p className="mt-2 line-clamp-2 text-sm leading-relaxed text-[#A8A49B]">
                    {item.description}
                  </p>
                </div>

                <div className="mt-5 flex items-center justify-between border-t border-white/10 pt-4 text-xs">
                  <span className="truncate text-[#A8A49B]">{item.creatorName}</span>
                  <span className="tabular-nums font-mono font-medium text-[#C8A45D] shrink-0">
                    {item.isFree ? 'Complimentary' : `$${(item.priceCents / 100).toFixed(2)}`}
                  </span>
                </div>
              </div>
            </button>
          ))}
        </div>
      )}
    </section>
  );
}
