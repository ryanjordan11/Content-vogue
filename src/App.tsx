import { useCallback, useEffect, useState } from 'react';
import { ArrowRight, X } from 'lucide-react';
import { AuthPanel } from './components/AuthPanel';
import { AtelierView } from './components/AtelierView';
import { GovernanceView } from './components/GovernanceView';
import { HeaderNav, type AppView } from './components/HeaderNav';
import { SecurityView } from './components/SecurityView';
import { VaultCatalogView } from './components/VaultCatalogView';
import { VaultImage } from './components/VaultImage';
import {
  apiFetch,
  type Capabilities,
  type SessionUser,
  type VaultEdition,
} from './lib/api';

const HERO_IMAGE = '/src/assets/images/hero_vault_sanctuary_1796192539655.jpg';

export default function App() {
  const [activeView, setActiveView] = useState<AppView>('overview');
  const [selectedSlug, setSelectedSlug] = useState<string | null>(null);
  const [authModalOpen, setAuthModalOpen] = useState(false);

  // Session token held strictly in React memory (never localStorage/sessionStorage)
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<SessionUser | null>(null);
  const [capabilities, setCapabilities] = useState<Capabilities | null>(null);
  const [featuredEditions, setFeaturedEditions] = useState<VaultEdition[]>([]);

  const loadCapabilities = useCallback(() => {
    apiFetch<Capabilities>('/api/config/capabilities')
      .then(setCapabilities)
      .catch(() => {});
  }, []);

  const refreshUser = useCallback(async () => {
    if (!token) return;
    try {
      const data = await apiFetch<{ user: SessionUser | null }>('/api/auth/me', {}, token);
      setUser(data.user);
      if (!data.user) {
        setToken(null);
      }
    } catch {
      setUser(null);
      setToken(null);
    }
  }, [token]);

  useEffect(() => {
    loadCapabilities();
    apiFetch<{ assets: VaultEdition[] }>('/api/assets')
      .then((d) => setFeaturedEditions((d.assets ?? []).slice(0, 3)))
      .catch(() => {});

    const params = new URLSearchParams(window.location.search);
    const slug = params.get('slug');
    if (slug) {
      setSelectedSlug(slug);
      setActiveView('vault');
    }
  }, [loadCapabilities]);

  function handleAuthenticated(nextUser: SessionUser, nextToken: string) {
    setUser(nextUser);
    setToken(nextToken);
    setAuthModalOpen(false);
    if (nextUser.role === 'CREATOR' && !nextUser.mfaEnabled) {
      setActiveView('security');
    }
  }

  async function handleLogout() {
    if (token) {
      await apiFetch('/api/auth/logout', { method: 'POST' }, token).catch(() => {});
    }
    setToken(null);
    setUser(null);
    setActiveView('overview');
  }

  function openEdition(slug: string) {
    setSelectedSlug(slug);
    setActiveView('vault');
  }

  return (
    <div className="flex min-h-screen flex-col bg-[#0B0B0D] text-[#F4F1EA]">
      <HeaderNav
        activeView={activeView}
        onNavigate={(view) => {
          setActiveView(view);
          if (view !== 'vault') setSelectedSlug(null);
        }}
        user={user}
        token={token}
        onOpenAuth={() => setAuthModalOpen(true)}
        onLogout={handleLogout}
      />

      <main className="flex-1">
        {activeView === 'overview' && (
          <>
            {/* 1. Split Editorial Hero */}
            <section className="mx-auto max-w-[1200px] px-6 pb-12 pt-10 lg:pt-14">
              <div className="grid items-stretch gap-10 lg:grid-cols-12">
                <div className="flex flex-col justify-between py-2 lg:col-span-6">
                  <div>
                    <p className="text-xs text-[#C8A45D]">
                      Zero-Knowledge Custody · HIPAA Technical Safeguards
                    </p>
                    <h1 className="mt-4 font-serif text-[clamp(2.25rem,4vw,3.75rem)] font-medium leading-[1.08] tracking-tight text-[#F4F1EA]">
                      Monetize Private Editions Inside an Encrypted Sanctuary.
                    </h1>
                    <p className="mt-5 max-w-[54ch] text-base leading-relaxed text-[#A8A49B]">
                      Built for couture houses, longevity clinics, and private advisors. Every file
                      is encrypted in your browser with AES-256-GCM before upload, guarded by TOTP
                      multi-factor authentication and dual Stripe and PayPal settlement.
                    </p>

                    <div className="mt-8 flex flex-wrap items-center gap-5">
                      <button
                        type="button"
                        onClick={() => {
                          setSelectedSlug(null);
                          setActiveView('vault');
                        }}
                        className="inline-flex items-center gap-2 rounded-md bg-[#C8A45D] px-6 py-3 text-xs font-semibold text-[#0B0B0D] transition-colors duration-150 hover:bg-[#DEC07C]"
                      >
                        Explore Private Vault <ArrowRight className="h-4 w-4" />
                      </button>

                      {!user ? (
                        <button
                          type="button"
                          onClick={() => setAuthModalOpen(true)}
                          className="text-xs font-medium text-[#F4F1EA] underline decoration-[#C8A45D]/60 underline-offset-4 transition-colors hover:text-[#C8A45D]"
                        >
                          Create Keypair or Sign In
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() =>
                            setActiveView(
                              user.role === 'ADMIN'
                                ? 'governance'
                                : user.role === 'CREATOR'
                                  ? 'atelier'
                                  : 'security'
                            )
                          }
                          className="text-xs font-medium text-[#C8A45D] underline underline-offset-4"
                        >
                          Signed in as {user.name}
                        </button>
                      )}
                    </div>
                  </div>
                </div>

                <div className="relative aspect-[16/10] overflow-hidden rounded-lg border border-white/10 bg-[#141418] lg:col-span-6 lg:aspect-auto">
                  <VaultImage
                    src={HERO_IMAGE}
                    alt="VogueVault private gallery pedestal and steel archival vault"
                    className="h-full w-full object-cover"
                  />
                  <div className="pointer-events-none absolute inset-0 bg-gradient-to-t from-[#0B0B0D]/75 via-[#0B0B0D]/10 to-transparent" />
                </div>
              </div>

              {/* 2. 4-Column Safeguard Strip (full-width row below hero split) */}
              <div className="mt-12 grid grid-cols-1 border-y border-white/10 sm:grid-cols-2 lg:grid-cols-4">
                <div className="border-b border-white/10 py-5 pr-6 lg:border-b-0 lg:border-r">
                  <p className="text-xs text-[#C8A45D]">01. Browser Encryption</p>
                  <p className="mt-1.5 text-sm text-[#F4F1EA]">
                    AES-256-GCM ciphertext & RSA-OAEP wrapped keys
                  </p>
                </div>
                <div className="border-b border-white/10 py-5 sm:pl-6 lg:border-b-0 lg:border-r lg:pr-6">
                  <p className="text-xs text-[#C8A45D]">02. Multi-Factor Custody</p>
                  <p className="mt-1.5 text-sm text-[#F4F1EA]">
                    Native RFC 6238 TOTP authenticator enforcement
                  </p>
                </div>
                <div className="border-b border-white/10 py-5 pr-6 sm:border-b-0 lg:border-r lg:pl-6">
                  <p className="text-xs text-[#C8A45D]">03. HIPAA Audit Controls</p>
                  <p className="mt-1.5 text-sm text-[#F4F1EA]">
                    15-minute idle logoff & immutable access ledger
                  </p>
                </div>
                <div className="py-5 sm:pl-6">
                  <p className="text-xs text-[#C8A45D]">04. Dual Settlement</p>
                  <p className="mt-1.5 text-sm text-[#F4F1EA]">
                    Stripe Checkout, PayPal Orders v2 & complimentary tiers
                  </p>
                </div>
              </div>
            </section>

            {/* 3. Featured Curated Editions */}
            <section className="mx-auto max-w-[1200px] px-6 py-12">
              <div className="flex items-end justify-between border-b border-white/10 pb-5">
                <div>
                  <p className="text-xs text-[#C8A45D]">Featured Editions</p>
                  <h2 className="mt-1 font-serif text-3xl font-medium text-[#F4F1EA]">
                    Selected Vault Releases
                  </h2>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedSlug(null);
                    setActiveView('vault');
                  }}
                  className="text-xs font-medium text-[#A8A49B] transition-colors hover:text-[#C8A45D]"
                >
                  View All Editions
                </button>
              </div>

              <div className="mt-8 grid gap-8 sm:grid-cols-2 lg:grid-cols-3">
                {featuredEditions.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => openEdition(item.slug)}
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
                        </div>
                        <h3 className="mt-2 font-serif text-2xl font-medium leading-snug text-[#F4F1EA] group-hover:text-[#C8A45D]">
                          {item.title}
                        </h3>
                        <p className="mt-2 line-clamp-2 text-sm leading-relaxed text-[#A8A49B]">
                          {item.description}
                        </p>
                      </div>
                      <div className="mt-5 flex items-center justify-between border-t border-white/10 pt-4 text-xs">
                        <span className="truncate text-[#A8A49B]">{item.creatorName}</span>
                        <span className="tabular-nums font-mono font-medium text-[#C8A45D] shrink-0">
                          {item.isFree
                            ? 'Complimentary'
                            : `$${(item.priceCents / 100).toFixed(2)}`}
                        </span>
                      </div>
                    </div>
                  </button>
                ))}
              </div>
            </section>
          </>
        )}

        {activeView === 'vault' && (
          <VaultCatalogView
            selectedSlug={selectedSlug}
            onSelectSlug={setSelectedSlug}
            user={user}
            token={token}
            capabilities={capabilities}
            onRequireAuth={() => setAuthModalOpen(true)}
            onRefreshUser={refreshUser}
          />
        )}

        {activeView === 'atelier' && (
          <AtelierView
            user={user}
            token={token}
            onNavigate={setActiveView}
            onRequireAuth={() => setAuthModalOpen(true)}
          />
        )}

        {activeView === 'governance' && (
          <GovernanceView
            user={user}
            token={token}
            capabilities={capabilities}
            onAuthenticated={handleAuthenticated}
            onNavigate={setActiveView}
            onRefreshCapabilities={loadCapabilities}
          />
        )}

        {activeView === 'security' && (
          <SecurityView
            user={user}
            token={token}
            onRequireAuth={() => setAuthModalOpen(true)}
            onRefreshUser={refreshUser}
          />
        )}
      </main>

      <footer className="border-t border-white/10 bg-[#0B0B0D] py-8">
        <div className="mx-auto flex max-w-[1200px] flex-wrap items-center justify-between gap-4 px-6 text-xs text-[#A8A49B]">
          <span>VogueVault · End-to-End Encrypted Digital Vault</span>
          <span>Client-Side AES-256-GCM · HIPAA §164.312 Audit Logged</span>
        </div>
      </footer>

      {authModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm">
          <div className="relative w-full max-w-md">
            <button
              type="button"
              onClick={() => setAuthModalOpen(false)}
              aria-label="Close sign in dialog"
              className="absolute right-4 top-4 z-10 rounded p-1.5 text-[#A8A49B] hover:text-[#F4F1EA]"
            >
              <X className="h-5 w-5" />
            </button>
            <AuthPanel onAuthenticated={handleAuthenticated} />
          </div>
        </div>
      )}
    </div>
  );
}
